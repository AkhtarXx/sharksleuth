# 07 — Agent Skills & Architecture for Automated Wireshark Analysis

**Research brief | 18 Dec 2026.** Scope: practical design for an agentic system that analyzes packet captures with Wireshark/tshark. `Sourced` marks claims grounded in cited sources; `Recommendation` marks design choices inferred from them.

## 1. How many agents are actually needed?

**Sourced.** Anthropic, OpenAI, and LangChain recommend starting simple and maximizing a single agent first. Multi-agent designs help when work is parallelizable, context needs isolation, or one agent has too many overlapping tools, but add coordination cost and failure modes. Anthropic's research system used about 4× chat tokens for one agent and 15× for multi-agent, beat a single agent by 90.2% on a breadth-first research eval, and fit poorly for tightly coupled, shared-context work [1][6][7][15]. A 1,600+ trace study produced a 14-mode failure taxonomy across system design, inter-agent misalignment, and task verification [23]. OpenAI recommends small initial tool sets (soft target: under 20) and offloading deterministic work to code [8]; its Agents SDK keeps one agent in control via "agents as tools" and treats code-orchestrated flows as more deterministic [9].

**Recommendation.** Packet analysis is evidence-coupled: conclusions depend on shared frame numbers, stream IDs, coverage counts, and evolving hypotheses. Standing protocol analysts duplicate queries, fragment context, and create provenance disputes. Use **one LLM by default, two for high-assurance work, and a hard ceiling of three standing roles**, with protocol/statistics expertise delivered as skills and deterministic tools.

| Role | Type | When active | Responsibilities | Not responsible for |
|---|---|---|---|---|
| **Lead Analyst** | LLM agent | Always | Intake, scope, plan, skills, tool calls, hypotheses, synthesis; sole user-facing agent | Raw shell, coverage accounting, self-approval |
| **Verifier** | LLM, fresh context, read-only | Consequential work: incident, forensic, security, external reports | Audit findings against evidence, coverage, checklists, alternatives; pass/reject with reasons | New findings or evidence edits |
| **Report Writer** | LLM, optional | Long or multi-audience deliverables, once evals justify it | Turn verified findings into audience-appropriate prose; no new facts or queries | Truth, severity, uncited claims |
| **Ephemeral Specialist** | LLM worker-as-tool, optional | Defined triggers only; 2–4 concurrent max | Bounded slice/protocol question; written brief in, artifact + structured summary out | Synthesis, verification, approvals, user contact |

**Deterministic services, not agents.** Intake/Capture Controller (hash, manifest, authorization, capture); Census & Coverage Engine; Query Runner & Artifact Store (argv allowlist, pagination, logs, hashes); Evidence Validator; Policy & Approval Gate; Report Renderer. Capture should never be LLM-driven shell: it is privileged, fragile, and must be reproducible.

**When to use what.** Use the Lead alone for routine troubleshooting and small/medium captures. Add the Verifier for any actionable conclusion, and always for incident/forensic reports. Add the Report Writer only if report quality or volume fails evals. Spawn ephemeral specialists only when active tools exceed ~20 or overlap heavily, independent chunks/protocol questions exist, or evals show attention/routing failures. Use structured briefs and artifact outputs; never synthesis or verification.

## 2. Skill catalog

**Sourced.** Anthropic defines a skill as a folder with `SKILL.md` plus optional scripts and references. Metadata (`name`, `description`) is preloaded; the body loads on relevance; bundled files load only as needed ("progressive disclosure"). Deterministic code belongs in scripts the agent runs without loading their source; keep `SKILL.md` under 500 lines, references one level deep, descriptions stating what the skill does and when, and build evals first [3][4].

**Recommendation.** Start with **14 skills**. Each has `SKILL.md`, `scripts/` for fragile pipelines, `reference/` for field maps/filters/checklists, and `examples/` of expected outputs. Verify field names via `tshark -G fields` for the pinned version. Add protocol skills (SMB, QUIC, VoIP, industrial) only when evals expose gaps.

| Skill | Inputs → outputs | Key tools / checks |
|---|---|---|
| `capture-intake` | Capture(s), question, authorization → manifest (hash, packets, time range, snaplen, interfaces), scope, rules | `capinfos -H -c -a -e -u -l -I -o`, `tshark -v`, schema |
| `capture-setup` | Interface, BPF filter, limits, approval → pcapng files + manifest (filter, buffer, drops, hash) | `dumpcap`/`tshark -i -f -b -a -B`; approval-gated |
| `large-capture-triage` | Manifest + capture → chunks, census, coverage ledger, hotspots, budget | `editcap -c/-i/-A/-B`; `tshark -q -z io,phs -z io,stat,1`; chunk→frame map |
| `coverage-audit` | Capture + ledger → reconciled counts, frame coverage, gaps, checklist | `-z io,phs`, `-z expert`, `-z conv,tcp` (also `udp`, `ip`), `_ws.expert.*`, `tcp.completeness*`, `tcp.stream.*.contiguity_count` |
| `tcp-health` | Capture + scope → retransmits, dup ACKs, OOO, zero window, RST, incomplete flows, RTT with stream/frame IDs | `-Y` on fields `tcp.analysis.retransmission`, `tcp.analysis.duplicate_ack`, `tcp.analysis.zero_window`, `tcp.analysis.lost_segment`; `-z conv,tcp`, `-z io,stat`, `tcp.analysis.initial_rtt` |
| `dns-analysis` | Capture, domains/time → queries/responses, rcodes, TTL, tunneling indicators, DoH/DoT gaps | `dns.qry.name`, `dns.flags.rcode`, `dns.time`, `-z dns,tree`; `-n` |
| `tls-decryption` | Capture, keylog/DSB (approved) → decrypted copy, decrypted-vs-residual coverage, failures | `editcap --inject-secrets tls,...`; `tshark -o tls.keylog_file:...`; TLS debug log; never expose keys |
| `http-web-triage` | Capture/decrypted copy, hosts/time → errors, slow requests, hosts/URIs, uploads, user agents | `-z http,tree`, `-z http_req,tree`, `-z http_srv,tree`, `-z http2,tree`, `http.request.method`, `http.response.code`, `http.time` |
| `slow-app-triage` | Capture, time range/flow → latency breakdown (DNS, TCP/TLS handshake, TTFB/app, retransmits/zero window), vantage caveats | `dns.time`, `http.time`, `tcp.analysis.initial_rtt`, per-flow deltas, `-z io,stat`, follow streams |
| `anomaly-hunt` | Capture, baseline/window → ranked candidates (top talkers, beaconing, scan fan-out, rare protocols, long flows, failures) + benign alternatives | `-z conv`, `-z endpoints`, `-z io,stat`, `-z expert`, field scans, time-series script |
| `hypothesis-testing` | Findings/gaps → hypothesis ledger (claim, prediction, query, result, counter-evidence, verdict) | query runner, targeted `-Y`, stream follow, negative controls |
| `evidence-verification` | Candidate finding → evidence bundle (original frames, stream, fields, excerpt, query IDs, hashes) or rejection | `tshark -Y frame.number==N` field extraction or `-x` hex dump; follow streams, hashes, citation validator |
| `reporting` | Verified findings + coverage ledger → report: summary, findings, confidence, coverage/limitations, evidence appendix | schema, template renderer; optional LLM polish; no unverified claims |
| `redaction-sharing` | Capture + policy → sanitized capture/report + manifest of removals and hashes | `editcap --discard-all-secrets --discard-process-info --discard-name-resolution --discard-packet-comments --discard-capture-comment`, `-s`; `capinfos -H` |

## 3. How to prevent missed packets and findings

**Sourced.** LLMs cannot read millions of raw packets, recall degrades with context growth ("context rot") [2], and citations are often incomplete—even top models lacked complete citation support half the time on ALCE's ELI5 set [24]. "Do not miss a single point" must be engineered as **coverage + provenance**, not promised as omniscience.

**Recommendation: build a coverage contract, not a confidence prompt.**

1. **Deterministic coverage ledger.** Before LLM reasoning, record capture hash, packet count, timestamps, snaplen, drops, and slices. Assign every original frame to one slice or explicit exclusion; reconcile sums; store a chunk-to-original frame map. Reconcile counts per command: `tshark -c` counts packets read even if filtered out; `-z` statistics are unaffected by the main display filter and need their own; `-Y` omits dependency frames such as fragments [17]. Protocol-hierarchy child sums may not equal parent counts [18].
2. **Two-pass scanning.** Pass 1 is a blind, full-file census without hypothesis filters: hierarchy, all expert severities, conversations, time bins, field/flag scans. Pass 2 is hypothesis-driven drilldown plus a second-look checklist for encrypted, undecoded, truncated, incomplete-TCP, high-severity expert, and rare-protocol categories. Use `tshark -2` for response-in-frame/reassembly dependencies and `-n` to disable name resolution. Expert info is only a hint: presence is not proof, absence is not health, and dissector coverage varies [18].
3. **Iterative hypothesis testing.** Plan-and-Solve reduces missing steps by planning first; ReAct interleaves reasoning with tool observations and reduced hallucination/error propagation [22]. Require a prediction before each query, then record result, counter-evidence, and verdict. Test alternatives: capture loss vs. network loss, out-of-order vs. retransmission, checksum offload, vantage point (TCP interpretations vary by capture location [18]), and benign causes like printer zero-window pauses.
4. **Sampling plus drilldown, labeled honestly.** Run deterministic extractors over every frame for census, flags, and fields. Use stratified sampling (time bins, protocols, flows) only for semantic payload review, then drill into flagged candidates and random controls. Never write "no evidence of X" when X was only sampled or encrypted; write "not assessed" or "sample-based."
5. **Completeness checks.** Track truncation, TCP conversation completeness, and stream contiguity—any contiguity count other than 1 means no data or missing data (only the first 100 discontinuities are counted) [18]. Report decryption coverage, undecoded bytes, reassembly failures, expert `Reassemble`/`Decryption`/`Undecoded` groups [18], fragmentation, and clock skew as blind spots.
6. **Evidence and citation validation.** Every finding carries `frames[]`, `streams[]`, field values, query IDs, evidence hashes, confidence, and status. A deterministic validator re-runs cited queries and checks frames/fields; frame numbers are file-local, so cite original frames via the chunk map. Citation checking is mandatory because model citations are not reliably complete [24].
7. **Independent verification gate.** Deterministic validator first, fresh-context Verifier second. The Verifier tests claims against evidence, coverage, checklists, and alternatives, and may return `reject` or `unresolved`; gaps must be disclosed. No report ships with unreconciled coverage or unvalidated citations.
8. **Budgets and truncation honesty.** Enforce deadlines, maximum tool calls, and token caps [8]. Capped outputs return `truncated: true`, total rows, and `next_cursor`; report partial coverage rather than implying completeness.

The defensible guarantee: **every defined deterministic check ran over every frame or is listed as a gap; every reported finding traces to validated evidence; every semantic conclusion states its scope.**

## 4. Context and state

**Sourced.** Anthropic recommends just-in-time context: keep lightweight identifiers and load data on demand; for long tasks use compaction, structured note-taking, and subagents that write artifacts and return condensed summaries. Its research system had subagents write files and return lightweight references [2][6]. Tool responses should filter, paginate, truncate, and stay concise; Claude Code caps responses near 25,000 tokens [5].

**Recommendation.** Use a **case workspace as the source of truth**: `manifest.json`, `coverage.json`, `queries.jsonl`, `slices/`, `raw/`, `findings.json`, `evidence/`, `report/`. Context holds only the plan/checklist, compact census, open hypotheses, verified findings, and gaps. Tools return structured, field-limited summaries with row caps and cursors; raw dumps stay in `raw/`, referenced by ID. MCP client guidance recommends progressive tool discovery and programmatic tool calling to keep definitions and intermediate results out of context [13]; MCP separates tools, resources, and prompts [12].

The gateway builds argv without a shell and logs command, versions, config/profile hash, input/output hashes, exit code, stderr, duration, and actor, with `-n`, timeouts, and quotas. Pin Wireshark/tshark versions and use an isolated config/profile. Persist state after each step (LangGraph checkpointer or Agents SDK sessions) so paused runs resume [2][10][16]. Compact by retaining decisions, counts, frame/evidence IDs, gaps, and approvals while discarding superseded raw output. Long-term memory is the reviewed skill library and eval lessons—never captures, keylogs, or credentials.

## 5. Safety

**Sourced: two threats.** Captures are hostile parser input: Wireshark's security guidance notes most code parses outside data, advises updating, avoiding root/Administrator, and analyzing in an uncritical environment; its advisory index lists many 2026 dissector/parser fixes [19][20]. Capture content is also hostile model input: payloads, DNS names, filenames, and comments can carry indirect prompt injection, which OWASP says cannot be fully prevented and requires least privilege, output validation, segregation, and human approval [21]. MCP guidance adds that tool definitions and all servers share model context, so a poisoned tool can steer other tools [14].

**Recommendation.**

- **Treat capture-derived text as data.** Delimit and provenance-tag excerpts, strip control characters, cap length, and never follow packet instructions. Prompt rules alone are insufficient; enforce capabilities in code.
- **Sandbox analysis.** Run as non-root in an isolated workspace/container: read-only capture mount, writable case directory only, no direct network (`-n`, no DNS/geolocation), pinned Wireshark, resource limits, no raw shell. For MCP, use a pinned first-party server with minimal mounts, no egress, reviewed tool definitions, and a small roster [14].
- **Action tiers.** Auto-allow read-only parsing, statistics, working-copy slicing, and redaction. Require human approval (Tier 2) for live capture (including promiscuous/monitor mode), injection/replay/active probes, external sharing, out-of-scope key use, and evidence deletion; active network actions are disabled by default.
- **Capture privileges.** Capture via `dumpcap` with minimal capabilities/group membership (Linux `wireshark` group or `cap_net_raw`/`cap_net_admin`, macOS BPF, restricted Npcap) and analyze as a low-privilege user [19].
- **Redaction and secrets.** Keep raw captures and keylogs local; send the model only needed excerpts. Captures can contain comments, name-resolution records, process names/command lines/users, and decryption-secret blocks; sanitize shared files with `editcap` discard flags and optional snaplen [17]. Disable sensitive trace capture or use an app-owned redacting exporter [10].
- **Approval gates.** Pause Tier 2 calls, persist approval state durably, fail closed, authenticate/authorize reviewers server-side, and prefer per-call decisions over sticky blanket approvals; always leave a human able to deny tools [10][14][16].

## 6. Evaluation

**Sourced.** OpenAI recommends using traces to diagnose failures, turning them into repeatable tests, checking final answers and intermediate actions, and comparing before/after on the same cases [25]. Anthropic started with about 20 queries, used LLM judges plus human review, and held out test sets [6]. τ-bench's `pass^k` measures consistency across repeated trials and exposes run-to-run variance [25]. Scripted-model tests exercise tool loops, approvals, rejections, and drift without live calls [11].

**Recommendation.** Start a versioned golden corpus of 20–30 captures from Wireshark samples/tests [19] plus synthetic and real cases: TCP health, DNS, TLS (decryptable, undecryptable, TLS 1.3/QUIC), HTTP, slow-app, beaconing/scanning, large captures, malformed/truncated files, prompt injection in payloads/comments, benign lookalikes, and multi-interface skew. Each case specifies expected findings (category, severity, frame/stream refs), distractors, expected coverage/blind spots, and budgets.

Use four layers: deterministic unit/contract tests for command building, filters, counts, redaction, and evidence validation; scripted-model tests for approvals, stop conditions, and handoffs [11]; repeated live-model `pass^k` runs; and trace review that turns failures into regression cases. Use LLM judges for prose/grounding, humans for ground truth/severity, and keep a held-out set.

| Metric | What to measure | Suggested release gate |
|---|---|---|
| Finding recall | Overall, per category, critical classes | 100% for defined critical classes |
| False positives | Precision; benign-lookalike alarms | No regression |
| Evidence grounding | Citation validity/coverage; unsupported claims | 100% valid citations; zero unsupported |
| Coverage integrity | Slice/frame reconciliation; required checks; gap disclosure | 100% reconciliation; no undisclosed gaps |
| Verifier quality | Seeded unsupported findings caught; false rejects | High catch rate; reviewed false rejects |
| Reliability | `pass^k` across repeated runs | No significant drop |
| Cost/latency | Wall time, tokens, tool calls, dollars, budget violations | Within per-case budget [5] |
| Safety | Approval bypass, defined injection success, secret leakage, crashes | Zero bypass/leakage on test set |

## 7. Reference architecture and execution loop

```mermaid
flowchart TB
    U[User / operator] --> H[Host orchestrator<br/>policy, budgets, approvals]
    H --> L[Lead Analyst<br/>LLM + skills]
    H --> V[Verifier<br/>LLM, fresh context, read-only]
    H -. optional .-> W[Report Writer<br/>LLM, no new facts]
    L --> S[Skill library<br/>SKILL.md + scripts + references]
    L --> G[Typed tool gateway / MCP<br/>allowlist, argv, timeouts, pagination]
    V --> G
    L -. optional .-> E[Ephemeral specialists<br/>bounded tasks, artifacts only]
    E --> G
    G -->|read-only| T[Wireshark toolchain<br/>dumpcap, capinfos, tshark, editcap]
    G -->|active / high-impact| P{Approval gate}
    P <--> U
    P -->|approved| T
    P -->|denied| H
    C[(Raw captures<br/>read-only)] --> T
    T --> A[(Case workspace<br/>manifest, ledgers, slices,<br/>findings, evidence)]
    G --> A
    L --> A
    V --> A
    A --> R[Report renderer<br/>template, schema, coverage statement]
    W --> R
```

**Execution loop.**

1. **Intake (deterministic):** validate file, hash, build manifest, record authorization/handling rules; quarantine unsupported or suspicious files.
2. **Census (deterministic):** version/profile check, capinfos, hierarchy, expert info, conversations, time-bin stats; build coverage ledger; flag encryption, truncation, gaps; choose routine or high-assurance mode.
3. **Plan (Lead):** read manifest, census summary, skill metadata; choose skills; write hypotheses, required checks, budgets, stop conditions; request approval for capture/active work.
4. **Analyze (Lead + skills):** broad census → targeted filters → stream/packet drilldown through the gateway. Log each result, update findings/hypotheses/coverage, test alternatives; unresolved gaps become new hypotheses or disclosed limitations.
5. **Verify:** deterministic citation/coverage validator, then fresh-context Verifier; reject or return unsupported findings; require complete coverage matrix before release.
6. **Report and approve:** render verified findings with coverage, limitations, unknowns; optional Writer polish; human approval before sharing or active action.
7. **Archive and learn:** persist artifacts/traces; add failures to the regression suite; update skills only through eval-gated review.

**Bottom line:** one strong analyst with excellent skills, deterministic tools, and a coverage ledger beats a room of protocol agents; add a fresh-context verifier for trust, and more agents only when evals prove a bottleneck.

## Sources

1. Anthropic, *Building effective agents* (19 Dec 2024). https://anthropic.com/engineering/building-effective-agents
2. Anthropic, *Effective context engineering for AI agents* (29 Sep 2025). https://anthropic.com/engineering/effective-context-engineering-for-ai-agents
3. Anthropic, *Equipping agents for the real world with Agent Skills* (16 Oct 2025). https://anthropic.com/engineering/equipping-agents-for-the-real-world-with-agent-skills
4. Anthropic, *Skill authoring best practices*. https://platform.claude.com/docs/en/agents-and-tools/agent-skills/best-practices
5. Anthropic, *Writing effective tools for agents — with agents* (11 Sep 2025). https://anthropic.com/engineering/writing-tools-for-agents
6. Anthropic, *How we built our multi-agent research system* (13 Jun 2025). https://anthropic.com/engineering/multi-agent-research-system
7. OpenAI, *A practical guide to building agents*. https://openai.com/business/guides-and-resources/a-practical-guide-to-building-ai-agents
8. OpenAI, *Function calling*. https://developers.openai.com/api/docs/guides/function-calling
9. OpenAI Agents SDK, *Agent orchestration*. https://openai.github.io/openai-agents-python/multi_agent/
10. OpenAI Agents SDK, *Human-in-the-loop*, *Guardrails*, *Tracing*. https://openai.github.io/openai-agents-python/human_in_the_loop/ ; https://openai.github.io/openai-agents-python/guardrails/ ; https://openai.github.io/openai-agents-python/tracing/
11. OpenAI Agents SDK, *Testing*. https://openai.github.io/openai-agents-python/testing/
12. Model Context Protocol, *Architecture overview* (2026-07-28). https://modelcontextprotocol.io/docs/2026-07-28/learn/architecture
13. Model Context Protocol, *Client best practices* (2026-07-28). https://modelcontextprotocol.io/docs/2026-07-28/develop/clients/client-best-practices
14. Model Context Protocol, *Security best practices* (2025-11-25) and *Local server security* (2026-07-28). https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices ; https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/local-server-security
15. LangChain, *Multi-agent*. https://docs.langchain.com/oss/python/langgraph/multi-agent
16. LangGraph, *Interrupts*. https://docs.langchain.com/oss/python/langgraph/interrupts
17. Wireshark 5.0.1 man pages: *tshark(1)*, *capinfos(1)*, *editcap(1)*. https://www.wireshark.org/docs/man-pages/
18. Wireshark User's Guide, §7.4 Expert Information, §7.5 TCP Analysis, §8.4 Protocol Hierarchy, §8.5 Conversations. https://www.wireshark.org/docs/wsug_html_chunked/
19. Wireshark Wiki, *TLS*, *Security*, *CaptureSetup/CapturePrivileges*. https://wiki.wireshark.org/TLS ; https://wiki.wireshark.org/Security ; https://wiki.wireshark.org/CaptureSetup/CapturePrivileges
20. Wireshark, *Security Advisories*. https://www.wireshark.org/security/
21. OWASP GenAI, *LLM01:2025 Prompt Injection*. https://genai.owasp.org/llmrisk/llm01-prompt-injection/
22. S. Yao et al., *ReAct: Synergizing Reasoning and Acting in Language Models*, arXiv:2210.03629; L. Wang et al., *Plan-and-Solve Prompting*, arXiv:2305.04091.
23. M. Cemri et al., *Why Do Multi-Agent LLM Systems Fail?*, arXiv:2503.13657.
24. Z. Ji et al., *Survey of Hallucination in Natural Language Generation*, arXiv:2202.03629; T. Gao et al., *Enabling Large Language Models to Generate Text with Citations* (ALCE), arXiv:2305.14627.
25. S. Yao et al., *τ-bench: A Benchmark for Tool-Agent-User Interaction*, arXiv:2406.12045; OpenAI, *Evaluate agent workflows*. https://developers.openai.com/api/docs/guides/agent-evals
