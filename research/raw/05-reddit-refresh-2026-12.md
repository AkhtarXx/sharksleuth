# Reddit Pain-Point Refresh — December 2026

**Stream:** fresh follow-up to `research/raw/03-reddit-pain-points.md` (2026-12-18)
**Study date:** 2026-12-20
**Sample window:** 2025-12-19 → 2026-12-20 (12 months), plus targeted keyword queries
**New threads coded:** 93 (21 carded below + 72 supporting) — none of the existing 18 cards / 42 supporting threads are reused
**Corpus:** 13,520 full-pull posts from 8 subreddits + ~237 keyword-query hits from 3 high-volume subreddits + comments for 61 threads

---

## 1. Executive summary

1. **The AI conversation changed in 2026.** A year ago the question was "can AI analyze pcaps?" (existing E9/E16/E17). Now the community has seen the wave land, and the dominant AI signal is **trust and quality backlash**: a catalog of 563 "Wireshark killer" AI pcap tools where 254 died within a day, "vibe coded slop" reactions to "Wireshark alternative" launches, "rushed vibe coded" MCP servers, and a user who caught a hosted AI pcap analyzer inventing a 16.5% retransmission rate and 14,310 dup ACKs that Wireshark did not show. The stated shape of a trusted tool is explicit in the threads: **consistent parsing → deterministic logic → AI on top to explain**, local, with frame-level evidence.
2. **A direct competitor appeared six days before this study.** Lossight (r/mcp, 2026-12-14) is a paid, offline pcap analyzer with a local stdio MCP server, 13 read-only tools, findings with verdict/severity/confidence/frames/"how spotted"/"what to do"/display filter, allow-dir policy, default address redaction, capture compare, indexed find, UDP gap and jitter tools, and forged-TCP-reset detection. It overlaps heavily with SharkSleuth's positioning. See §7.
3. **Large captures remain the most intense engineering pain**, and the 2026 discussion has moved from "it's slow" to a specific technical objection: **tshark dissection is linear state, so splitting by size breaks TCP analysis; partition by session** — and splitters can silently drop packets with exit code 0 (PcapSplitter: 48 packets reported, 44 on disk). A 2.5 GB / 1.9M-packet capture took 6–7 hours and OOM'd before streaming + field selection cut it to ~70 minutes. SharkSleuth's boundary-overlap chunking is directionally right but does not yet answer the session-state objection; docs admit state spanning >2× overlap can be missed.
4. **TCP labels still mislead, and overclaiming is now a visible competitor failure mode.** New cases: dup ACK/retransmissions blamed on an SQL server that turned out to be STP/MAC flapping; "packet loss" that was reordering; one-sided SharkTap capture in production; a capture-path artifact concern from a 4×10GbE packet-broker setup; PMTUD black hole stalling TLS after ClientHello. A competitor was publicly called out for false retransmission/dup-ACK counts.
5. **VoIP is the biggest unaddressed domain** (12 new threads, intensity 5): "signaling looks perfect, call is broken"; intermittent choppy audio where "network looks fine"; carriers/providers blaming the local side; cloud-hosted SIP over TLS where Wireshark shows "literally nothing". The r/VOIP community is openly hostile to AI/vendor pitches ("They are trying to sell some AI shiiiii"), so this must be led by deterministic RTP/SIP math, not AI framing.
6. **Intermittent capture ("always one step behind") is unchanged and under-productized.** Ring buffers are loved by power users but manual; users ask how to organize 13 TB captures; taps silently go one-sided in production; "by the time I dig deeper everything is back to normal."
7. **Learning/overwhelm is louder and monetized** (167-upvote Wireshark Labs post: "40,000 packets staring back"; 57-upvote "What and how to learn Wireshark???"), but it is training demand, not a pro-tool purchasing trigger.
8. **Filters are fading as a standalone pain** (6 threads vs 16 in existing research) and plain-English filter helpers are appearing (SharkAssist, plainshark). The residue is "even using filters, I don't know what to look for" — intent/diagnosis, not syntax.
9. **Privacy is now a precondition, not a feature.** 13 threads: upload distrust for AI tools, "sample report before upload", MCP production security, local models because commercial assistants refuse security questions, and even a non-technical user terrified that an ex "sees my texts through Wireshark". Local-first is table stakes; proof of local processing is the differentiator.

---

## 2. Method and access limitations

### 2.1 What I did

- **Direct Reddit access failed.** `www.reddit.com/...json`, `old.reddit.com`, and `api.reddit.com` returned **HTTP 403** from this environment; `old.reddit.com` returned a shell page; the `websearch` tool errored on every query; DuckDuckGo HTML returned a bot-anomaly page; PullPush timed out. **No Reddit page was read directly.** Nothing below is quoted from a live Reddit page.
- **Primary source: Arctic Shift** (`arctic-shift.photon-reddit.com/api`), a public Reddit archive API, reached successfully. It returned post records (title, selftext, score, num_comments, created_utc, subreddit, author, url) and comment records (body, score, author, parent_id) consistent with current dates (latest posts 2026-12-17..19).
- **Full-year pulls** via `/api/posts/search` with `after=2025-12-19`, `before=2026-12-21`, paginated 100 at a time:
  - r/wireshark 225 · r/netsec 4,350 · r/AskNetsec 2,359 · r/VOIP 1,870 · r/Cisco 2,138 · r/netsecstudents 1,425 · r/IPv6 667 · r/meraki 486 → **13,520 posts**.
- **Targeted keyword queries** (`query=` searches title+selftext in Arctic Shift) for high-volume subs where a full pull was impractical:
  - r/cybersecurity: `pcap` 28, `wireshark` 68, `tshark` 4, `packet capture` 12, `network forensics` 51, `packet analysis` 19 (182 hits, overlaps not fully deduped).
  - r/mcp: `wireshark` 5, `pcap` 6, `tshark` 4 (15 hits).
  - r/sysadmin: `wireshark` 30, `pcap` 10 (40 hits).
  - Multi-word queries on r/mcp, r/sysadmin, r/homelab, r/devops, r/blueteamsec, r/kubernetes repeatedly hit archive-side 422 timeouts ("Timeout. Maybe slow down a bit") or 429s when run concurrently; those queries were abandoned. **r/homelab, r/devops, r/kubernetes, r/blueteamsec, r/Ubiquiti, r/ccna and r/ITCareerQuestions are therefore under-covered** (ccna/ITCareerQuestions deliberately skipped as student/career noise).
- **Comments:** fetched via `/api/comments/search?link_id=…&limit=100` for 61 threads, sorted locally by score. Comment scores and bodies are archive snapshots.
- **Coding:** read titles + selftext of all keyword-matching posts in the full pulls (and all hits in query files), selected candidates by relevance/engagement, fetched comments for the strongest ones, then coded 93 new threads into 17 themes (a thread can carry multiple themes). 21 are carded below; 72 are listed as supporting.

### 2.2 Limitations (read before trusting any number)

- **Archive snapshot, not live Reddit.** Scores/comments are as stored by Arctic Shift when retrieved on 2026-12-20; live values may differ. Comment counts in post records can lag the comment API (e.g., 1r4b9qe: post says 82 comments, archive returned 89 records including removed/deleted). One card (1wlzj2p) shows `c=0` on both r/wireshark and r/netsec cross-posts even though the body says "Following up on my last post…" and "Someone on Reddit suggested…" — the discussion exists somewhere the archive query did not return; I quote only the post body.
- **Sampling is not uniform.** Full pulls cover r/wireshark, r/VOIP, r/Cisco, r/netsec, r/AskNetsec, r/IPv6, r/netsecstudents, r/meraki completely for the window. r/cybersecurity, r/mcp, r/sysadmin are keyword-only. **AI/MCP frequency (21) is inflated by design** because I explicitly queried MCP/AI-adjacent terms and because builders post there; it should be read as "high supply-side and discussion activity", not a prevalence estimate. Conversely, r/sysadmin and r/networking-scale enterprise voices are under-sampled.
- **Vendor/self-promo contamination is significant in the AI theme.** Several high-signal AI posts are by builders: 1y4cms2 (author works on PacketSafari), 1y1sssi (PcapAnalyzer author), 1xym935 (Wireshark Labs), 1ykl7u7 (Lossight team, disclosed), 1spl1pt (Pearcer), 1shumzq (Phantom Brain), 1rljlzg (HPD), 1sx02kp/1sx07sv (SharkMCP), 1rwawx8 (wiresharkmcp), 1u24l45 (TraceLens). **The practitioner signal in those threads is the comments/reactions, not the OP.** I mark builders where relevant. r/VOIP 1wqlg37 reads like vendor content and top comments call it out.
- **One misposted thread:** 1r79vuq's title is about BLE sniffing but its body is an 802.11-decryption question; it was removed. Not quoted.
- **No live Reddit search / no vote verification.** Upvotes for comments are archive values; "top comment" means highest-scoring among the ≤100 comments returned, which may not be the true top comment on very large threads.
- **Quotes** are verbatim, ≤25 words; "…" marks omission; "[sic]" marks typos; translations are marked as mine. Everything under "Pain" or "[inference]" is my interpretation.
- **Intensity (1–5)** is my qualitative coding, not measured.

---

## 3. Theme ranking (new sample) and comparison with existing research

Counts = tagged threads among the 93 newly coded threads (cards + supporting); a thread can count in multiple themes. Existing counts are from `03-reddit-pain-points.md` §3 (~70-thread multi-year corpus).

| Theme | New threads | Cards | New intensity | Existing threads / intensity | Change vs existing |
|---|---|---|---|---|---|
| AI-assisted analysis & tool trust | 21* | 8 | 4.5 | 8 / "demand" | **↑↑ new shape**: demand is now conditional; trust/quality backlash, MCP crowding, local-first proof |
| Root-cause triage / cross-layer / "prove it's not the network" | 19 | 7 | 4.5 | 11 / 4.5 | **↔ / ↑**: still top; new cross-layer SASE, PMTUD, carrier blame, one-sided capture |
| Learning curve / practice / overwhelm | 14 | 3 | 3.5 | 8 / 3 | **↑**: high engagement (167, 57 upvotes), commercialized training (Wireshark Labs) |
| TCP labels / latency attribution / capture artifacts | 14 | 6 | 5 | 9 / 5 | **↔ / ↑**: competitor false-positive complaint; STP→dup ACK; reordering≠loss; capture-path artifacts |
| Privacy / security of captures & tools | 13 | 4 | 4 | 5 / 3 | **↑**: upload distrust, sample-report demand, MCP security, local models, spy fears |
| VoIP / RTP / SIP | 12 | 3 | 5 | 7 / 4.5 | **↑**: cloud VoIP/TLS blind spot; carrier blame; still zero deterministic tooling from SharkSleuth |
| Large captures / parallel / multi-file | 10 | 4 | 5 | 10 / 5 | **↔**: new objection "split by session, not size"; silent splitter loss; 2.5 GB 6–7 h OOM |
| TLS / encrypted traffic (incl. QUIC, PQ, session tickets) | 10 | 1 | 4.5 | 10 / 5 | **↔**: shifts to QUIC Initial confusion, PQ key share visibility, cloud VoIP over TLS, resumption tickets |
| Capture permissions / install / interfaces | 9 | 0 | 3 | 10 / 3.5 | **↔**: npcap, libwireshark symbols, Debian/Ubuntu install, enterprise ban on Npcap drivers |
| Reporting / bulk export / tshark scripting | 8 | 1 | 3.5 | 8 / 3.5 | **↔**: 100-capture bulk split "takes hours"; slow post-capture querying (Zeek+DuckDB); throughput stats |
| Intermittent / always-on capture / vantage | 8 | 3 | 4.5 | 6 / 4.5 | **↑**: "always one step behind"; ring buffer loved but manual; 13 TB organization question; tap one-sided in prod |
| Wireshark UI/UX complexity & bugs | 6 | 1 | 2.5 | (in learning) | new split-out: "only use 10% of features"; packet-list UI regression; conversations blank |
| Filters / display filters | 6 | 0 | 3 | 16 / 3 | **↓**: LLM filter helpers commoditizing it; residue is "don't know what to look for" |
| Remote / cloud / K8s / Docker capture | 5 | 1 | 3.5 | 8 / 4 | **↓ frequency, changed shape**: K8s operator, Docker, WLC src+dst limitation, ERSPAN; less SSH-travel |
| Process attribution (app/PID → packet) | 4 | 1 | 3.5 | — | **new** |
| Wireless (monitor mode, WPA) | 3 | 0 | 3.5 | 9 / 4 | **↓**: WPA3-vs-WPA2 decryption confusion; 802.11 decrypted but no L4 visible |
| Cost / licensing | 0 | 0 | 1.5 | 4 / 2 | **↓**: no cost complaints; spend exists for training (WCA, $79–$200 labs) and paid specialist tools (Lossight) |

\* AI count inflated by targeted MCP/keyword queries; see §2.2.

### 3.1 What is genuinely new vs the 2026-12-18 study

1. **AI quality backlash with evidence** (cards N1–N5, N10–N11): graveyard of 563 AI pcap tools; "vibe coded slop"; "rushed vibe coded" MCPs; false retransmission/dup-ACK report; explicit "deterministic logic first, AI explains" architecture stated by a practitioner.
2. **Lossight** (N2): local-first read-only MCP pcap analyzer with explained findings — the closest thing to SharkSleuth in the wild; launched 2026-12-14.
3. **Session-aware parallelization objection** (N7–N8): tshark is linear state; size-splitting breaks TCP analysis; splitters can silently drop packets with exit 0.
4. **Capture vantage as a first-class doubt** (N16, supporting 1xavohr, 1sw5wm9, 1ueiqc5, 1v9z19q): one-sided taps, capture-path artifacts, "0 Wireshark packets", absence of evidence vs evidence of absence.
5. **Cloud VoIP over TLS** (N12): SIP/SRTP to hosted PBX makes Wireshark look empty; "is TLS blocking me?" — new variant of the TLS theme.
6. **Cross-layer SASE/cloud triage** (N17): VPC flow logs + firewall logs + pcap each partial; hours to isolate.
7. **IPv6 PMTUD black hole stalling TLS** (N18, 46 upvotes / 60 comments) — a concrete, teachable pcap pattern absent from the old study.
8. **Process attribution** (supporting 1s0z1g5, 1wad5kh, 1xgozrg, 1wgnvgn): "PID per packet", Lua process dissector, Tracexy "App or process → Session → Finding → Evidence → Packet".
9. **Modern TLS subtopics**: QUIC Initial key derivation confusion (1vupvrc), post-quantum ML-KEM handshake visibility (1qrrzb7, 13 comments), TLS session-resumption ticket mismatch only found by reading traces (1s617b3), EAP-TLS cipher suite Wireshark can't identify (1udlgxp).
10. **MCP architecture norms** (supporting 1tj8v63 comments, 1uqmqmx, 1ykl7u7): bounded evidence, avoid one giant "analyze everything" tool, treat PCAP as hostile input, cap decode depth, audit tool calls, token attribution.
11. **AI-generated tooling security distrust** (1wad5kh comments): "1.6k luas line of code script probably vibe coded… running something like this from the Internet."
12. **Learning demand is now monetized and loud** (N20, 1xym935 167 upvotes, 1wrdqlz problem simulator, Wireshark Labs, CellStream profiles, WCA course reviews).

### 3.2 What is fading or shifting

- **Filter syntax** as a standalone complaint (6 vs 16), replaced by "even with filters I don't know what to look for" and by AI filter helpers.
- **Wireless** (3 vs 9) and **cost** (0 vs 4).
- **Remote capture** as "travel to site" (SSH/rsync) is less visible; remote now means cloud/K8s/Docker/WLC/ERSPAN.
- **Install/permission friction** did not fade (9 threads), it just moved to Npcap, libwireshark symbol errors, Debian/Ubuntu packaging, and enterprise bans on capture drivers.

### 3.3 What is unchanged

- Large captures are still the most intense performance pain; TCP labels still mislead; TLS still confuses; vendor/carrier blame still drives evidence gathering; intermittent problems still win because captures are taken at the wrong time or from the wrong place; privacy still gates AI adoption.

---

## 4. Evidence cards (21 new)

Format: **N# · "Title"** — r/subreddit, date (UTC) — score / comments as of 2026-12-20 via Arctic Shift — URL. Quotes are verbatim, ≤25 words; attribution in brackets.

### AI-assisted analysis, trust and quality

**N1 · "Every 'Wireshark killer' I could find, buried in one place. Wireshark attended."** — r/wireshark, 2026-11-24 — 19 / 4 — https://www.reddit.com/r/wireshark/comments/1y4cms2/every_wireshark_killer_i_could_find_buried_in_one/
*Builder post (author says he works on PacketSafari); comments are light banter ("Thank you ChatGPT").*
> "563 found. 254 lived exactly one day. 159 of those never got a single star." — OP
> "It stays on your machine, while the AI tools all start with 'upload your capture'." — OP

**Pain:** AI pcap tools are seen as churnware; local processing + respecting people who want to read packets is the stated virtue of Wireshark. Also a directory of 563 competitors for anyone building in this space.

**N2 · "I built a local MCP server that reads pcap files and says what's wrong in them (13 read-only tools; I'm on the team that makes it)"** — r/mcp, 2026-12-14 — 1 / 0 — https://www.reddit.com/r/mcp/comments/1ykl7u7/i_built_a_local_mcp_server_that_reads_pcap_files/
*Builder post, paid product (Lossight, free 72-hour trial), disclosed.*
> "With raw tshark output the agent has to know which fields to pull and then reason over thousands of lines." — OP
> "I wanted the agent to get findings that are already explained." — OP

**Pain:** raw tshark → LLM is too brittle; the market is moving to pre-digested, explained findings exposed as read-only MCP tools. Lossight's tool list (capture_summary, capture_findings, capture_vantage, capture_udp_gaps, capture_jitter, capture_crypto, capture_compare, find_packets, mac_vendor_lookup, rules_status, list_modules, run_profile, check_policy), default address redaction, allow-dir env, explainable health score, and "verdict, severity, confidence, frame numbers, how it was spotted, what to do, display filter" is a direct feature-for-feature competitor to SharkSleuth's MCP + deterministic findings. See §7.

**N3 · "Pearcer: Modern Wireshark Alternative with Threat Detection"** — r/cybersecurity, 2026-04-19 — 0 / 5 — https://www.reddit.com/r/cybersecurity/comments/1spl1pt/
*Builder post; removed by mods for advertising.*
> "Vibe coded slop by the look at it… how can I make that assessment with a vibe coded, unmaintained, single dev project named after himself?" — comment (score 7)
> "Wireshark has a guarantee based on size and age that my assessment is based on the data being analysed and not some error of the software" — same comment (excerpt)

**Pain:** "Wireshark alternative" framing triggers hostility; the core objection is epistemic — can I trust the tool's output not to be software error? Age, maturity, maintainership and non-AI provenance are treated as correctness evidence. [inference] For SharkSleuth this is a positioning rule: never claim to replace Wireshark; make the analysis auditable and the project visibly maintained/tested.

**N4 · "HPD (Hex Packet Decoder) now have AI feature – looking for feedback"** — r/netsec, 2026-03-05 — 0 / 0 — https://www.reddit.com/r/netsec/comments/1rljlzg/
> "Packet analyzers decode the fields well, but they don't really explain what's happening at a higher level." — OP
> "Would something like this actually be useful, or would it create more confusion than help?" — OP

**Pain:** the gap is explanation, not decoding; even the builder is unsure whether AI explanations reduce or add confusion. Direct validation of "explain what this means for my problem" — and of the need for grounded, non-hallucinated explanations.

**N5 · "Looking for Wireshark Expert"** — r/wireshark, 2026-12-14 — 10 / 14 — https://www.reddit.com/r/wireshark/comments/1ykscam/looking_for_wireshark_expert/
> "I had it evaluated by a company I found on Upwork who said the data suggested an attempt to redirect but I wasn't completely satisfied" — OP
> "A duplicate IP/MAC finding alone is not enough to establish ARP spoofing." — comment (score 3)

**Pain:** people already pay outsiders to interpret captures and come away unsatisfied; Wireshark's own "same IP, different MAC" flag is not proof of spoofing. Comments point to DHCP reuse, virtual adapters, sleep/wake, failover. [inference] This is a concrete case for a "challenge this finding" mode that checks alternative explanations before using alarming language.

**N10 · "Built a PCAP Analysis Tool That Correlates TCP, DNS, and TLS Issues"** — r/wireshark, 2026-06-10 — 3 / 15 — https://www.reddit.com/r/wireshark/comments/1u24l45/
*Builder post (TraceLens, hosted upload).*
> "The report said there were critical issues with a high (16.5%) retransmission rate and 14,310 DUP ACK's out of 17,148 packets." — comment u/djdawson
> "the first version was too aggressive with TCP duplicate ACK and retransmission detection." — OP reply

**Pain:** the most concrete public failure of an AI pcap analyzer in the sample: a real iperf capture produced a false "critical" retransmission/dup-ACK verdict that Wireshark contradicted; the real cause was iperf's transmit buffer, not visible in the capture. Commenters also asked for a sample report before upload and visible retention/privacy terms. OP's reply: pure ACK packets inflated the counters; fix is sequence-range-based, conservative logic.

**N11 · "SharkMCP: A swiss-knife mcp server for analysing PCAP files with Wireshark."** — r/cybersecurity, 2026-04-27 — 19 / 3 — https://www.reddit.com/r/cybersecurity/comments/1sx02kp/ ; same post r/wireshark 2026-04-27 — 8 / 2 — https://www.reddit.com/r/wireshark/comments/1sx07sv/
*Builder post (SharkMCP).*
> "the hard part is still reliability… you kind of need: consistent parsing, some deterministic logic, then AI on top to explain it." — comment on r/wireshark
> "they all look like rushed vibe coded projects rather than mature projects" — comment on r/cybersecurity (score 6)

**Pain:** practitioners articulate the exact architecture SharkSleuth uses (deterministic first, AI explains) and distrust the current crop of MCP pcap servers as immature. Another comment asks why an MCP server is needed at all instead of letting a local model call `sharkd` directly.

### Large captures, parallelization and multi-file scale

**N6 · "Streaming tshark output into Go: how I cut a 2.5 GB PCAP job from 6-7 hours to 70 minutes"** — r/wireshark, 2026-08-10 — 6 / 0 — https://www.reddit.com/r/wireshark/comments/1vkajc6/ (also r/netsec, removed)
> "Worked fine until I hit a 2.5 GB file — 1.9 million packets, 6-7 hours, then OOM crashes." — OP
> "Curious whether anyone's found a good approach for parallelising tshark work beyond splitting the input file." — OP

**Pain:** three separate tshark passes + full JSON dissection → OOM; consolidating to one pass with `-T fields`/`-T ek` streaming got it to ~70 min single-threaded. Still too slow; parallelizing is an open question for practitioners.

**N7 · "tshark's dissection is linear state — here's how I got concurrency anyway"** — r/wireshark, 2026-08-26 — 7 / 3 — https://www.reddit.com/r/wireshark/comments/1vytduz/tsharks_dissection_is_linear_state_heres_how_i/
> "Not by splitting on size — a TCP stream cut mid-conversation loses the state the dissector needs — but by session" — OP
> "The overlap is the flow-level split itself, which is what I was using PcapSplitter for before moving it in-process with gopacket." — OP comment (score 1)

**Pain:** the sharpest technical critique of naive parallel pcap processing in the sample. `tcp.analysis.*` depends on per-conversation state; goroutines on the consumer do nothing; splitting by size/time corrupts stream analysis. The author partitions by complete TCP sessions, then runs N tshark processes.

**N8 · "The tool said it wrote 48 packets. Only 44 were there"** — r/wireshark, 2026-09-21 — 0 / 0 (archive snapshot) — https://www.reddit.com/r/wireshark/comments/1wlzj2p/the_tool_said_it_wrote_48_packets_only_44_were/ ; cross-post r/netsec 2026-09-21 — 7 / 0 — https://www.reddit.com/r/netsec/comments/1wlzrut/silent_packet_loss_in_pcapsplitter_a_file_collision/ ; also r/netsecstudents — https://www.reddit.com/r/netsecstudents/comments/1wlzxun/
> "PcapSplitter reported 12 files and 48 packets, but on disk, there were 11 files and 44 packets." — OP
> "Exit code zero and printed 'Finished' on standard output." — OP

**Pain:** session splitting is not enough; a TCP 5-tuple reuse caused file truncation/collision and silent packet loss with a success exit code. [inference] This is the strongest argument for SharkSleuth to publish packet-count reconciliation and split-integrity checks rather than just "parallel mode".

**N9 · "Need assistance bulk filtering a folder full of captures."** — r/wireshark, 2026-05-11 — 0 / 5 — https://www.reddit.com/r/wireshark/comments/1ta5f65/need_assistance_bulk_filtering_a_folder_full_of/
> "I have 100 captures that were unfiltered… But that's going to take hours." — OP

**Pain:** multi-capture batch work (split each of 100 files into tcp / udp+icmp / other) is still a scripting exercise; OP ended up with a PowerShell loop over tshark; commenters wrote batch files by hand.

### TLS, encrypted traffic and cloud VoIP

**N12 · "Cloud hosted VoIP, can't see anything in Wireshark, is TLS blocking me?"** — r/VOIP, 2026-08-12 — 4 / 7 — https://www.reddit.com/r/VOIP/comments/1vm6e8f/cloud_hosted_voip_cant_see_anything_in_wireshark/
> "filtered for SIP and got literally nothing… Is there a real way to trace/troubleshoot calls when you don't have PBX access" — OP
> "You can't decrypt if you are using a cloud service. You would need the private key from the provider." — comment

**Pain:** hosted VoIP over TLS/SRTP leaves a support-level admin with no PBX access and an empty Wireshark filter; the honest answer is "you cannot decrypt; capture before encryption or get a provider trace." [inference] This is a TLS-readiness case with a VoIP accent: SharkSleuth's "cannot decrypt because…" output plus "what metadata still answers" is the right shape.

### VoIP / RTP / SIP

**N13 · "Why are SIP calls still so difficult to debug in 2026?"** — r/VOIP, 2026-09-26 — 0 / 20 — https://www.reddit.com/r/VOIP/comments/1wqlg37/why_are_sip_calls_still_so_difficult_to_debug_in/
*Reads like vendor content; top comments treat it as an AI pitch.*
> "A call can show a successful SIP flow… while the actual call experience is completely broken." — OP
> "They are trying to sell some AI shiiiii" — comment (score 14)

**Pain:** the SIP ladder can be perfect while media is one-way, silent, or dropped; the problem spans signaling, SDP/NAT, RTP, codecs, carrier. The community's reaction is itself the finding: AI-framed VoIP pitches are rejected; deterministic media analysis is the credible wedge.

**N14 · "intermittent call quality issues driving me crazy, network looks fine"** — r/VOIP, 2026-02-14 — 2 / 11 — https://www.reddit.com/r/VOIP/comments/1r4h1zo/intermittent_call_quality_issues_driving_me_crazy/
> "never consistent enough to diagnose properly. Network monitoring shows nothing obvious, qos is configured correctly, bandwidth is plenty." — OP
> "Starting to wonder if it's the provider or the handsets or something environmental I'm not measuring." — OP (excerpt)

**Pain:** intermittent choppy audio/dropped calls affecting some users some of the time; classic "always one step behind" VoIP case. Top comment: "'Network looks fine' is a pretty useless metric." Commenters push PingPlotter, jitter/latency analysis, codec mismatch, VLAN/QoS.

### Intermittent problems, always-on capture and capture vantage

**N15 · "Intermittent packet loss but no clear source"** — r/Cisco, 2026-04-25 — 3 / 8 — https://www.reddit.com/r/Cisco/comments/1svlhwy/intermittent_packet_loss_but_no_clear_source/
> "By the time i dig deeper everything is back to normal. Feels like i always one step behind the issue." — OP

**Pain:** loss hits different VLANs at different times (RDP disconnects, lag), no interface counters, logs, or STP changes; by the time capture starts, it's gone. Replies suggest IP SLA, continuous ping, checking duplicate IPs — i.e., more instrumentation, not a one-shot capture.

**N16 · "WireShark with SharkTap only seeing one side of network traffic"** — r/wireshark, 2026-08-17 — 7 / 11 — https://www.reddit.com/r/wireshark/comments/1vqukng/wireshark_with_sharktap_only_seeing_one_side_of/
> "Now that they are in production, every capture I take is only seeing the communication From the PLC." — OP

**Pain:** worked during the weekend test; in production only one direction appears. OP later: power-cycling the tap restores both directions (buffer issue), workaround breaks the link; hopes the capture persuades remote IT to set up a port mirror. [inference] A tool that detects "one-sided flow" and says "suspect capture vantage, not network fault" would have saved days.

### Root cause across layers

**N17 · "Network security troubleshooting tools that actually work for SASE environments?"** — r/AskNetsec, 2026-05-21 — 7 / 2 — https://www.reddit.com/r/AskNetsec/comments/1tjijui/network_security_troubleshooting_tools_that/
> "we pull VPC flow logs, firewall logs, and packet captures, but each view is partial. changes in one layer don't line up with the others." — OP
> "recent incident took hours to isolate." — OP

**Pain:** AWS Transit Gateway + inline Palo Alto + Okta + EC2/EKS/on-prem; symptoms are latency/intermittent drops; the culprit was a firewall app-id override while identity hadn't propagated. Each data source is partial; no single layer gives the picture. [inference] This is the cloud-era version of "prove it's not the network" — pcap analysis has to state its scope (one vantage, one segment) rather than pretend to be end-to-end.

**N18 · "IPv6 is 'broken' when PMTUD fails - and Happy Eyeballs doesn't save you"** — r/ipv6, 2026-09-18 — 46 / 60 — https://www.reddit.com/r/ipv6/comments/1wjl4xu/ipv6_is_broken_when_pmtud_fails_and_happy/
> "The TLS handshake starts — and then stalls after the initial ClientHello message." — OP
> "After packet captures and testing, the problem is very clearly MTU-related." — OP

**Pain:** PPPoE MTU 1492 vs LAN 1500; IPv6 HTTPS fails, TCP MSS 1440, server bytes 100–2955 missing, client repeatedly ACKs 100 and SACKs later data. A textbook pcap-diagnosable black hole (missing ICMPv6 Packet Too Big), with 60 comments blaming Azure Front Door and ICMP-blocking routers. [inference] "TLS stalls after ClientHello" should be a deterministic detector that checks MTU/PMTUD before blaming TLS.

**N19 · "STP BPDU Conflict and MAC Address Flapping Issues"** — r/Cisco, 2026-07-02 — 8 / 15 — https://www.reddit.com/r/Cisco/comments/1ulm4cz/stp_bpdu_conflict_and_mac_address_flapping_issues/
> "I noticed a massive amount of [TCP Dup ACK] and [TCP Retransmission] packets. Many of these were directly tied to an SQL server." — OP

**Pain:** Wireshark's TCP expert labels pointed at an SQL server; the real story was L2 (STP BPDU conflict / MAC flapping across 13 switches and 75 APs). [inference] Validates two SharkSleuth choices: never report TCP labels as root cause without L2/context checks, and say explicitly when evidence points outside the capture's layer.

### Learning, practice and Wireshark complexity

**N20 · "What and how to learn Wireshark???"** — r/cybersecurity, 2026-07-18 — 57 / 42 — https://www.reddit.com/r/cybersecurity/comments/1uzo1mq/what_and_how_to_learn_wireshark/
> "I've watched a lot of youtube video and to be honest I didn't understand much" — OP
> "The way to think about it isn't 'learning Wireshark,' it's 'learning how to do <X> with Wireshark.'" — comment (score 34)

**Pain:** learners drown in features; the helpful framing is task-first ("diagnose slow login", "find why auth fails"), not tool-first. Strong engagement (57 upvotes, 42 comments) shows this is a live recruitment/learning moment.

**N21 · "I built a native macOS packet viewer on top of Wireshark libraries. Looking for feedback from Wireshark users."** — r/wireshark, 2026-10-27 — 54 / 10 — https://www.reddit.com/r/wireshark/comments/1xgozrg/
*Builder post (Proxyman founder, open-source TCP Viewer).*
> "I probably only use 10% of its features." — OP
> "Most of the time, I just want to capture packets, inspect TCP/UDP traffic, follow streams, and find which app is making a connection." — OP

**Pain:** Wireshark's surface area is too big for routine work; the common job is app/process → connection → stream. Commenters ask for a Windows build and raise GPL derivative-work questions. Note the builder ships CLI + MCP integration too.

---

## 5. Supporting threads (new, not carded)

All dates/scores/comments as of 2026-12-20 via Arctic Shift; URLs are Reddit thread URLs.

### AI tools, MCP and trust

- r/wireshark — "We built `wiresharkmcp`, an MCP server that turns Wireshark into a toolset AI agents can actually use." (2026-03-17, 1/0) — 38 MCP tools + live capture + artifacts; allowlist env. https://www.reddit.com/r/wireshark/comments/1rwawx8/
- r/netsec — "MalShark: MCP-Powered Malware Traffic Analysis — Benchmarked Against Real Malware" (2026-05-27, 7/0) https://www.reddit.com/r/netsec/comments/1tp7cg2/
- r/mcp — "Building an MCP Server for PCAP Analysis — Looking for Architecture & Best Practice Suggestions" (2026-05-21, 2/2) — comments: "I'd avoid one giant 'analyze everything' tool. Make the agent prove each step from bounded evidence"; "treat PCAP as hostile input: sandbox the parser, cap decode depth, and log tool calls/output for audit." https://www.reddit.com/r/mcp/comments/1tj8v63/building_an_mcp_server_for_pcap_analysis_looking/
- r/mcp — "I built mcptail, a passive wiretap that shows what your MCP servers are actually doing" (2026-07-08, 1/0) — "A session eats 80k tokens and you can't point to the server that ate them." https://www.reddit.com/r/mcp/comments/1uqmqmx/i_built_mcptail_a_passive_wiretap_that_shows_what/
- r/cybersecurity — "Phantom Brain v0.9: local LLM + WPA2 handshake validation + cross-device dataset – no cloud, no API" (2026-04-10, 1/0) — "Manual analysis is slow. Cloud AI sends data out." https://www.reddit.com/r/cybersecurity/comments/1shumzq/
- r/cybersecurity — "Seeking feedback on my new tool- SharkAssist" (2026-03-19, 0/0) — floating helper that crafts Wireshark queries from intent: "I am very bad in remembering the commands but most of the time i remember what i want to achieve". https://www.reddit.com/r/cybersecurity/comments/1ry631q/seeking_feedback_on_my_new_tool_sharkassist/
- r/wireshark — "I built Tracexy: an open-source native macOS Wireshark alternative focused on sessions and evidence" (2026-09-15, 30/4) — "App or process → Session → Finding → Evidence → Packet"; best-effort process attribution; local-first. https://www.reddit.com/r/wireshark/comments/1wgnvgn/
- r/wireshark — "I built a free, self-hosted tool that flags problems in pcap files – looking for captures that break it" (2026-11-21, 8/6) — PcapAnalyzer, 27 detectors, Docker, optional AI off by default; comments: "You mean, Claude built, yes?" and "i am not a developer, im a netowrk engineer and alwys needed something like this". https://www.reddit.com/r/wireshark/comments/1y1sssi/
- r/wireshark — "I built a free, self-hosted tool…" cross-post in r/sysadmin (2026-07-10, 0/3) — see 1usskq5 below; r/sysadmin 2026-11-21 cross-posts were removed.
- r/netsecstudents — "NetScope – offline-first pcap analysis and IR tool for Windows (open source)" (2026-08-08, 5/0) — worker-threaded parser, optional tshark/Suricata/Zeek/YARA, Markdown/HTML reports. https://www.reddit.com/r/netsecstudents/comments/1viumzm/
- r/wireshark — "Pcap Flow Lab – an open-source flow-based PCAP/PCAPNG analyzer, looking for feedback" (2026-08-21, 1/0) https://www.reddit.com/r/wireshark/comments/1vunfws/
- r/cybersecurity — "Tracewell: Network Traffic Analyzer for SOC Triage (Open-Source MVP)" (2026-11-25, 2/0) — YAML rules, sessions, plain-language summaries. https://www.reddit.com/r/cybersecurity/comments/1y5kqjh/
- r/wireshark — "plainshark: plain english instead of 10000 wireshark filters" (2026-12-05, 1/0) https://www.reddit.com/r/wireshark/comments/1ydug2p/
- r/netsecstudents — "Local Ai" (2026-10-16, 4/3) — "Commercial chat assistants tend to block any security-related questions and refuse to answer how something works." https://www.reddit.com/r/netsecstudents/comments/1x7fd7s/local_ai/
- r/AskNetsec — "Securing MCP in production" (2025-12-28, 4/5) — "I know about indirect injection and unauthorized tool use, but I'm looking for the 'gotchas.'" https://www.reddit.com/r/AskNetsec/comments/1py3u5j/securing_mcp_in_production/

### Large captures, bulk processing and querying

- r/cybersecurity — "Query PCAPs with SQL" (2026-03-26, 1/0) — "I've been working with PCAP analysis recently and found querying traffic pretty slow after capture." → Zeek + Parquet + DuckDB in one container. https://www.reddit.com/r/cybersecurity/comments/1s483al/query_pcaps_with_sql/
- r/sysadmin — "Tired of manual PCAP analysis for SMBs, so I wrote a Python script to automate the baseline. Would this be useful to anyone else?" (2026-07-10, 0/3; flair "Advertising"; a moderator removal notice for marketing appears in comments) — "I got tired of waiting for a 2GB capture to load in Wireshark just to figure out which workstation I needed to isolate"; "I was burning hours manually parsing network dumps". Commenter: integrate with Zeek rather than build a new silo. https://www.reddit.com/r/sysadmin/comments/1usskq5/tired_of_manual_pcap_analysis_for_smbs_so_i_wrote/
- r/wireshark — "Easy to determine speed/throughput stats on one PC" (2026-04-27, 2/6) — wants automated throughput numbers from a pcap without omitting overhead bytes. https://www.reddit.com/r/wireshark/comments/1sx14ox/easy_to_determine_speedthroughput_stats_on_one_pc/
- r/ipv6 — "Measuring IPv4 vs IPv6 usage with Wireshark Fairly / Less Biased" (2026-05-20, 9/7) — commenters: "This is a very inefficient method at a larger scale… use tcpdump… netflow". https://www.reddit.com/r/ipv6/comments/1tivlff/
- r/netsecstudents — "Weekend lab idea: capture 1 hour of your own outbound traffic. Mine hit 347 servers / ~17 companies." (2026-10-07, 0/0) — 1,336,206 packets, ~870 MB; "100% encrypted — you can analyze destinations, volumes and timing; never payloads." https://www.reddit.com/r/netsecstudents/comments/1wzr8vr/weekend_lab_idea_capture_1_hour_of_your_own/
- r/wireshark — "Wireshark functionality in a browser, k8s and on the go" (2026-10-05, 11/0) — webshark on sharkd; Kubernetes operator captures from multiple pods at once. https://www.reddit.com/r/wireshark/comments/1wy3fin/wireshark_functionality_in_a_browser_k8s_and_on/

### TCP, latency and capture artifacts

- r/wireshark — "Does flow-based distribution keep TCP analysis sane across Niagara Networks capture ports?" (2026-10-20, 3/1) — "I'd rather not mistake a capture-path artifact for a network problem." https://www.reddit.com/r/wireshark/comments/1xavohr/does_flowbased_distribution_keep_tcp_analysis/
- r/Cisco — "Unable to pinpoint the cause of continuous packet loss with streaming services" (2026-04-26, 3/4) — "I have been able to capture intermittent packet loss (easily reproducible on wireshark)"; OP later: "There are no actual drops, but packet reordering." https://www.reddit.com/r/Cisco/comments/1sw5wm9/unable_to_pinpoint_the_cause_of_continuous_packet/
- r/Cisco — "What broke first when you moved from MPLS to internet-based WAN?" (2026-05-06, 65/36) — "jitter is killing VoIP calls"; "we're reacting to whatever the internet does." https://www.reddit.com/r/Cisco/comments/1t5747w/what_broke_first_when_you_moved_from_mpls_to/
- r/sysadmin — "Anyone experienced significant TCP errors due to drivers? Lenovo" (2026-03-03, 5/9) — "On wired connection we have about a third of the packets be TCP errors, mainly retransmissions and duplicate ack's." Wi-Fi pcap showed none; suspects Lenovo P1 drivers. https://www.reddit.com/r/sysadmin/comments/1rjvasg/anyone_experienced_significant_tcp_errors_due_to/
- r/sysadmin — "Surface Pro 10 (5G/WWAN) + Windows 11 25H2: UDP traffic dies after a few minutes while TCP continues to work" (2026-06-24, 2/3) — "UDP requests leave the client. No corresponding UDP responses are observed." https://www.reddit.com/r/sysadmin/comments/1ueiqc5/surface_pro_10_5gwwan_windows_11_25h2_udp_traffic/
- r/sysadmin — "Win 11 25H2 endpoints deadlocking on SSPI/Kerberos calls… 0 Wireshark packets" (2026-07-29, 16/9) — "Wireshark captures ZERO network packets on Port 88/DNS/CLDAP" — absence of traffic as diagnostic evidence. https://www.reddit.com/r/sysadmin/comments/1v9z19q/win_11_25h2_endpoints_deadlocking_on_sspikerberos/
- r/ipv6 — "IPv6 works generally, but some UDP connections intermittently fail over 5G" (2026-08-21, 9/22) — top reply: "if you proxy, check that PMTUD works… icmpv6 packet too big may not be received". https://www.reddit.com/r/ipv6/comments/1vuv0uu/ipv6_works_generally_but_some_udp_connections/
- r/ipv6 — "IPv6 in UK - BT/EE and ICMP Type 2 - is it very prevalant to not have PTB?" (2026-03-03, 11/14) — "my evidence was a bit ad-hoc and it's now closed" — wants ISP-grade evidence. https://www.reddit.com/r/ipv6/comments/1rk3uhu/ipv6_in_uk_btee_and_icmp_type_2_is_it_very/

### TLS / QUIC / modern crypto

- r/wireshark — "How is Wireshark decrypting QUIC Client Hellos?" (2026-08-21, 3/6) — "I was noticing that it is somehow able to decrypt the TLS Client Hellos of QUIC packets"; answer: QUIC Initial keys are derivable, not secret. https://www.reddit.com/r/wireshark/comments/1vupvrc/how_is_wireshark_decrypting_quic_client_hellos/
- r/cybersecurity — "Has anyone seen a PQ TLS handshake yet?" (2026-01-31, 2/13) — "I have heard and seen ML KEM listed as supported before but I have yet to capture a packet that's actually using it." https://www.reddit.com/r/cybersecurity/comments/1qrrzb7/has_anyone_seen_a_pq_tls_handshake_yet/
- r/sysadmin — "Spent hours debugging TLS cert which was never the problem" (2026-03-28, 5/2) — "The only symptom was slightly elevated CPU… until I started actually reading the Wireshark traces." Cause: session-resumption tickets issued by one instance, presented to another without shared ticket key. https://www.reddit.com/r/sysadmin/comments/1s617b3/spent_hours_debugging_tls_cert_which_never_was/
- r/sysadmin — "FortiAuthenticator with Windows 11 24H2 / 802.1x - Cipher suite change" (2026-06-23, 1/0) — "The PCAP then shows that the client is requesting a cipher suite change that Wireshark cannot identify." https://www.reddit.com/r/sysadmin/comments/1udlgxp/fortiauthenticator_with_windows_11_24h2_8021x/
- r/wireshark — "WIRESHARK Decrypting SSL Key Help export SSLKEYLOGFILE=…" (2026-03-16, 3/2) — shell one-liner mistake and running Chrome as root. https://www.reddit.com/r/wireshark/comments/1ruuglw/
- r/netsecstudents — "How to view SSL handshake packet logs via curl or any other tools??" (2026-01-12, 2/5) — wants handshake visibility without Wireshark. https://www.reddit.com/r/netsecstudents/comments/1qal4v7/how_to_view_ssl_handshake_packet_logs_via_curl_or/

### VoIP (additional)

- r/VOIP — "UCM6301 - 70% Outbound Packet Loss - 20s RTP Gaps - Inbound is perfect" (2026-01-22, 4/13) — "The provider is claiming the issue is on our side, and my captures seem to confirm a massive local outbound issue." https://www.reddit.com/r/VOIP/comments/1qjrl86/ucm6301_70_outbound_packet_loss_20s_rtp_gaps/
- r/VOIP — "Flowroute/3CX - Outbound call gets 200 OK, shows connected, but destination never receives the call" (2026-04-07, 5/21) — "Packet capture shows that that flowroute is returning 200 OK then blank RTP packets which is consistent." https://www.reddit.com/r/VOIP/comments/1sf33dg/flowroute3cx_outbound_call_gets_200_ok_shows/
- r/VOIP — "Please help: strange one-way audio problem - only on Tuesdays" (2026-01-13, 3/11) — "RTP/audio can be seen on the packet capture leaving the WAN port of the router. It does not arrive to the PBX." Years-long intermittent case tied to cable ISP modems. https://www.reddit.com/r/VOIP/comments/1qc0iwq/please_help_strange_oneway_audio_problem_only_on/
- r/VOIP — "Question for the hands on VoIP engineers and technicians" (2026-09-10, 10/25) — "how many of you and how often do you use packet capture and analysis when troubleshooting VoIP? Or do you just depend on logs?" Top comments: "Both."; "Couldn't do my job as easy without wireshark!"; "Packet capture are a good way to understand what's going wrong. Logs are a good way to understand how to fix what's going on." https://www.reddit.com/r/VOIP/comments/1wcmtgl/question_for_the_hands_on_voip_engineers_and/
- r/VOIP — "VoIP Engineers and Techs who use Wireshark - Profiles that will change your life" (2026-09-16, 35/9) — free SIP/SDP/RTP/IAX/etc. profiles; high engagement for a profile drop. https://www.reddit.com/r/VOIP/comments/1whua28/voip_engineers_and_techs_who_use_wireshark/
- r/VOIP — "Practicing analyzing packet captures" (2026-03-11, 2/2) — wants SIP/RTP pcaps with jitter, one-way audio, failed registrations to practice. https://www.reddit.com/r/VOIP/comments/1rqjmdz/practicing_analyzing_packet_captures/
- r/wireshark — "SR NTP timestamp ranging from 1977-2032 within minutes. Help me understand the data." (2026-04-03, 5/9) — camera UDP/RTCP: "The receiver report shows massive jitter. But the strangest thing is the sender reports show wildly off NTP timestamps." https://www.reddit.com/r/wireshark/comments/1sbit16/
- r/wireshark — "Getting decoder-reassembled udp fragments from tshark, like I see them in wireshark…" (2026-05-07, 3/3) — T.38 fax over T.38/UDPTL; tshark `-T fields` can't easily expose what the GUI shows. https://www.reddit.com/r/wireshark/comments/1t6f55d/getting_decoderreassembled_udp_fragments_from/

### Intermittent capture, always-on and capture organization

- r/wireshark — "I just can't stop using Wireshark's Ring Buffer when capturing…" (2026-02-26, 14/1) — "dealing with multiple manageable size files instead of say one big file generally speeds things up too". https://www.reddit.com/r/wireshark/comments/1rffbeh/i_just_cant_stop_using_wiresharks_ring_buffer/
- r/cybersecurity — "How to structure PCAPs" (2026-04-03, 2/3) — "Do I just throw all arguments and have a 13 TB file in the morning or is there a standard framework for naming different types of the capture within multiple files?" https://www.reddit.com/r/cybersecurity/comments/1sbbpb3/how_to_structure_pcaps/
- r/cybersecurity — "Onde começo?" (2026-09-19, 0/3) — [my translation] "My biggest problem is looking at those outputs full of data (numbers, IPs, protocols, etc.) and giving up. Even using filters, I don't know what to look for." https://www.reddit.com/r/cybersecurity/comments/1wk7fxq/
- r/wireshark — "Problem simulator tool??" (2026-09-27, 13/6) — "all of my learning has been based on determined or fixed outcomes"; wants to diagnose a problem they did not create. https://www.reddit.com/r/wireshark/comments/1wrdqlz/problem_simulator_tool/
- r/wireshark — "Most people learn Wireshark in a course and then never get enough reps. So we built the reps." (2026-11-17, 167/12) — Wireshark Labs promo; "they open the capture, and the screen is just 40,000 packets staring back." https://www.reddit.com/r/wireshark/comments/1xym935/most_people_learn_wireshark_in_a_course_and_then/
- r/wireshark — "Wireshark video for Beginners" (2026-03-02, 22/13) — "For me, it was ephemeral ports, the overwhelm of the interface / not knowing what to do next." https://www.reddit.com/r/wireshark/comments/1rituh8/wireshark_video_for_beginners/
- r/wireshark — "Where to begin?" (2026-07-22, 8/9); "How to analyse and find the list of devices connected to network." (2026-03-30, 7/9); "Moving from Nmap scans to active packet analysis: What made Wireshark finally 'click' for you?" (r/cybersecurity, 2026-09-09, 2/11); "How do I built a practical (homelab) setup to learn and apply wireshark." (2026-05-20, 5/3). URLs in `coded_threads.json` appendix / §8.

### Permissions, install and interfaces

- r/wireshark — "I have a problem with installing npcap" (2026-04-04, 4/23) — long troubleshooting thread, still unresolved. https://www.reddit.com/r/wireshark/comments/1sc1fv8/
- r/wireshark — "how the fuck do i install it on ubuntu???" (2026-01-24, 0/2); "Cant install wireshark on my debian laptop help please" (2026-05-25, 1/3); "/lib/x86_64-linux-gnu/libwireshark.so.19: no symbols" (2026-02-02, 1/2 — Ubuntu 24.04 symbol lookup error after upgrade); "Problem upon attempting to open any interface" (2026-06-24, 3/3). https://www.reddit.com/r/wireshark/comments/1ql8nsr/ · https://www.reddit.com/r/wireshark/comments/1tn78o2/ · https://www.reddit.com/r/wireshark/comments/1qthhvg/ · https://www.reddit.com/r/wireshark/comments/1uef0ce/
- r/cybersecurity — "Windows DNS server query and response lodging" (2026-04-15, 2/1) — AD team "won't allow drivers like npcap for packet capture to be installed"; wants ETW alternative. https://www.reddit.com/r/cybersecurity/comments/1smb869/windows_dns_server_query_and_response_lodging/
- r/wireshark — "Is possible to read packets with modern routers?" (2026-02-20, 9/13) — capture at router level? https://www.reddit.com/r/wireshark/comments/1r9ywoy/is_possible_to_read_packets_with_modern_routers/

### Remote, cloud, Kubernetes and Docker capture

- r/wireshark — "How to see IPs though a server on a Docker?" (2026-02-04, 1/3) — remote Raspberry Pi 4s in the US → server in France; tshark on all interfaces incl. Docker bridges. https://www.reddit.com/r/wireshark/comments/1qvn1ll/how_to_see_ips_though_a_server_on_a_docker/
- r/Cisco — "Cisco 9800 Troubleshoot tools" (2026-02-16, 2/3) — WLC packet capture requires both source and destination; wants all traffic from one client. https://www.reddit.com/r/Cisco/comments/1r6863s/cisco_9800_troubleshoot_tools/
- r/Cisco — "Configuring ERSPAN on a ISR 1121 or similar?" (2026-01-29, 1/1). https://www.reddit.com/r/Cisco/comments/1qq94vs/configuring_erspan_on_a_isr_1121_or_similar/

### Process attribution

- r/wireshark — "Is It Possible to make Wireshark Process-Aware (PID per Packet)?" (2026-03-22, 3/8) — "I've been wishing it could be process-aware, specifically, mapping each packet to the originating PID/process." Answers: ptcpdump, Stratoshark, Red Hand Collector. https://www.reddit.com/r/wireshark/comments/1s0z1g5/is_it_possible_to_make_wireshark_processaware_pid/
- r/wireshark — "Filter by originating process in Wireshark" (2026-09-08, 1/9) — 1.6k-line Lua dissector; top comment: "A 1.6k luas line of code script probably vibe coded, would could go wrong running something like this from the Internet." https://www.reddit.com/r/wireshark/comments/1wad5kh/

### Wireless

- r/wireshark — "Any way to confirm clients are on WPA3 vs WPA2?" (2026-01-31, 2/6) — "Is there some way I can examine the encrypted packets (with or without my PSK) to confirm whether a client's MAC address is 'speaking' WPA2 or WPA3 with the AP?" Answer: capture handshakes, check EAPOL (SAE vs PSK), RSN info. https://www.reddit.com/r/wireshark/comments/1qs8xs4/any_way_to_confirm_clients_are_on_wpa3_vs_wpa2/

### Filters, UX and reporting (residual)

- r/wireshark — "I'm a newbie looking for a filter" (2026-03-27, 2/8) — typing `lldp` shows all broadcast packets; needs `lldp && !eth.dst == …`-style guidance. https://www.reddit.com/r/wireshark/comments/1s55sqq/im_a_newbie_looking_for_a_filter/
- r/wireshark — "Http packet issues" (2026-11-20, 7/7) — class assignment; `http` filter makes packets disappear (traffic is HTTPS). https://www.reddit.com/r/wireshark/comments/1y0wfob/http_packet_issues/
- r/wireshark — "Display filter confusion" (2026-01-01, 1/0) https://www.reddit.com/r/wireshark/comments/1q1b7rr/display_filter_confusion/
- r/wireshark — "UI changed and now background of each packet is splitted" (2026-11-12, 18/9); "Help my conversations disappeared!" (2026-02-15, 1/2); "Is there a way to show multiple selected packets?" (2026-06-15, 4/6). https://www.reddit.com/r/wireshark/comments/1xupc6f/ · https://www.reddit.com/r/wireshark/comments/1r56nbr/ · https://www.reddit.com/r/wireshark/comments/1u6frq7/
- r/wireshark — "Dissectors that convert structured pcapng comments to actual, filterable fields?" (2026-07-28, 3/3) — bespoke protocol metadata dumped in pcapng comments, not fields. https://www.reddit.com/r/wireshark/comments/1v9a7f4/
- r/AskNetsec — "Unified Network Analysis with Zeek, Suricata, and TShark" (2026-12-08, 1/2) — "Capture once, read from three tools." https://www.reddit.com/r/AskNetsec/comments/1yfyv7t/unified_network_analysis_with_zeek_suricata_and/

### Privacy / security of captures

- r/wireshark — "My privacy has been breeched by my partner, what can he see?" (2026-03-19, 32/66) — "My boyfriend texted me saying he's able to see all the texts i've sent through Wireshark on his computer, remotely." Non-technical fear; massive engagement. https://www.reddit.com/r/wireshark/comments/1rxwuqu/my_privacy_has_been_breeched_by_my_partner_what/
- r/wireshark — "I want to sell my data" (2026-01-31, 0/7) — wants to sell old pcaps/text dumps. https://www.reddit.com/r/wireshark/comments/1qrr23p/i_want_to_sell_my_data/
- r/AskNetsec — "Pcap logs" (2026-06-11, 3/8) — "Does anyone know someone who can interpret p cap logs?" Top comment: "One of the best ways to increase unwarranted paranoia is to run a network monitor, look at pcap logs…" https://www.reddit.com/r/AskNetsec/comments/1u3bi9v/pcap_logs/

### Adjacent high-engagement sysadmin threads (not pcap-tool pain, but show the triage context)

- r/sysadmin — "sporadic authentication failures occurring in exact 37-minute cycles. all diagnostics say everything is fine. im losing my mind." (2026-02-14, 314/82) — Kerberos/AD triage; no pcap. Shows the "correlate everything across sources" mindset. https://www.reddit.com/r/sysadmin/comments/1r4b9qe/

---

## 6. Practitioner asks vs my inference

### 6.1 Explicitly stated in the new threads

1. **"Explain what this means" on top of decoded fields** — why is this retransmitted, what does this DNS response imply, is this normal (N4); explain the capture instead of dumping rows (N2, N20).
2. **Reliability before automation** — deterministic parsing/logic first, AI only to explain (N11); "would it create more confusion than help?" (N4); false-positive complaint (N10).
3. **A sample report before uploading anything; visible retention and privacy terms** (N10 comments).
4. **Local-first processing** — "It stays on your machine" (N1); "Manual analysis is slow. Cloud AI sends data out." (1shumzq); local LLM for security study because hosted assistants refuse (1x7fd7s).
5. **Parallelism that preserves stream state** — partition by session, not size (N7); silent splitter loss must be caught (N8).
6. **Bulk operations** — split 100 captures into protocol buckets (N9); throughput stats (1sx14ox); "which workstation do I isolate" summary from a 2 GB capture (1usskq5).
7. **TLS/encrypted traffic honesty** — can I see anything? what can I still learn if I can't decrypt? (N12, 1vupvrc, 1qrrzb7, 1vm6e8f).
8. **VoIP: why is the call broken when SIP looks fine?** (N13, N14, 1qjrl86, 1sf33dg, 1qc0iwq).
9. **Capture from the right place at the right time** — ring buffer (1rffbeh), organization across many files (1sbbpb3), one-sided tap detection (N16), "always one step behind" (N15).
10. **Practice reps and task-first learning** (N20, 1xym935, 1wrdqlz, 1rqjmdz).
11. **Process/app context** — which app is talking (N21, 1s0z1g5, 1wgnvgn).
12. **MCP design guidance** — bounded evidence, small tools, hostile-input posture, audit logs (1tj8v63 comments).

### 6.2 My inference (not stated literally by any thread)

- A "capture integrity / vantage" preflight would change the verdict in at least five new threads (N16, 1xavohr, 1sw5wm9, 1ueiqc5, 1v9z19q).
- SharkSleuth's parallel mode should be re-architected around stream-complete partitions, or at minimum publish reconciliation and boundary-state caveats; otherwise N7/N8 are a ready-made objection to its headline "handles 1M+ packets" claim.
- The "AI pcap tool" category is overcrowded at the bottom (563 graveyard entries; several self-promo posts per month) and thin at the top (few maintained, tested, auditable tools). Differentiation is evidence quality, test suites, and maturity signals — not model choice.
- VoIP is the highest-value vertical add-on because it combines frequency, intensity, an existing Wireshark-profile culture, and no credible AI-native incumbent in the sample.
- A "learning mode" is high-reach but low-monetization; it is better used as top-of-funnel/community goodwill than as a paid tier.

---

## 7. Competitive signal (new, from this sample)

These are tools posted by builders in the window. I have not tested any; descriptions are as claimed in the posts.

| Tool | Thread | Claimed shape | Overlap with SharkSleuth |
|---|---|---|---|
| **Lossight** (PathProbe, paid, 72 h trial) | 1ykl7u7, r/mcp, 2026-12-14 | Offline pcap/pcapng analyzer; local stdio MCP; 13 read-only tools; findings with verdict/severity/confidence/frames/how spotted/what to do/display filter; addresses redacted by default; allow-dir env; capture_compare (missing/delayed/TTL-changed packets; 600k-packet pair in 1–2 s); indexed find in 1 GB+; UDP gaps; jitter; crypto; capture_vantage; forged TCP reset detection; 0–100 health score | **Very high.** Same local-first, read-only MCP, explained-findings, allow-dir, redaction positioning. SharkSleuth differentiators must be: deterministic validator + coverage ledger + independent Verifier, skills pack, filter builder, TLS readiness check, broader protocol detectors, open/customizable provider layer. Lossight's capture_compare, capture_vantage, indexed find, and jitter/crypto tools are gaps to close. |
| **Tracexy** (open source, macOS) | 1wgnvgn, r/wireshark, 2026-09-15 | Native macOS; sessions; best-effort process attribution; evidence-linked TCP findings (resets, retrans, overlaps, out-of-order); local-first; "App or process → Session → Finding → Evidence → Packet" | High concept overlap; macOS-only, GUI-first. Its process-attribution and session framing validate the roadmap in §8. |
| **PcapAnalyzer** (open source, Docker) | 1y1sssi, r/wireshark, 2026-11-21 | 27 deterministic detectors (SYN→RST, retrans, zero window, PMTUD black holes, DNS/DHCP, IPsec/WireGuard/OpenVPN one-way, port scans, cleartext logins); local; optional BYO-key AI off by default | Medium-high on detectors; self-hosted Docker; weak on reporting/verification. |
| **TraceLens** (hosted) | 1u24l45, r/wireshark, 2026-06-10 | Upload pcap; correlates TCP/DNS/TLS; human-readable report | Cautionary tale: false retrans/dup-ACK verdict; upload model got privacy pushback. |
| **wiresharkmcp / SharkMCP / mcp-wireshark / MalShark** | 1rwawx8, 1sx02kp, 1roepse (existing), 1tp7cg2 | MCP servers exposing tshark/sharkd tools (some with live capture, export, 38 tools) | Crowded; community calls them immature; SharkSleuth's typed read-only, no-shell, allowlisted design is the differentiator to prove. |
| **webshark** | 1wy3fin, r/wireshark, 2026-10-05 | Browser UI on sharkd; Kubernetes operator capturing from multiple pods | Relevant to K8s/remote gap. |
| **PacketQL** | 1s483al, r/cybersecurity, 2026-03-26 | Zeek + Parquet + DuckDB in one container; SQL over pcap | Alternative "fast repeated queries" architecture; complements tshark, doesn't replace it. |
| **NetScope** | 1viumzm, r/netsecstudents, 2026-08-08 | Offline Windows IR platform; TS parser worker-threaded; optional tshark/Suricata/Zeek/YARA; Markdown/HTML reports; response actions | Security-IR oriented; includes host response actions SharkSleuth deliberately avoids. |
| **Pcap Flow Lab / PacMap / Tracewell / Pearcer / Phantom Brain / SharkAssist / plainshark** | 1vunfws, 1sry6lc, 1y5kqjh, 1spl1pt, 1shumzq, 1ry631q, 1ydug2p | Flow-level viewers, 3D graphs, SOC triage, wireless handshake, NL filter helpers | Long tail; mostly single-maintainer, several removed as self-promo; supports the "graveyard" observation. |

---

## 8. Product implications for SharkSleuth

Status legend: **Addressed** = shipped and documented; **Partial** = partly shipped or bounded, with a known limitation; **Gap** = not addressed.

### 8.1 Pain → current coverage

| Pain (new evidence) | SharkSleuth coverage today | Verdict |
|---|---|---|
| Explain, don't just decode (N2, N4, N20) | Deterministic `analyze` findings + Lead Analyst/Verifier + report explanations; frame citations; skills | **Addressed in design; unproven publicly** |
| AI trust: false positives, "vibe coded" distrust (N3, N10, N11) | Validator + independent Verifier + coverage ledger + "flags are hints" caveats | **Partial** — needs public false-positive tests/benchmark; no external benchmark yet |
| Privacy before upload / local-first (N1, N10, 1shumzq, 1x7fd7s) | Local-first; no auto upload; credential redaction; keylog never to model; MCP allowlist | **Addressed** — needs visible proof (sample reports, data-flow doc) |
| Large captures slow / OOM (N6, 1usskq5, 1s483al) | One-pass census; parallel chunking with boundary overlap; `--no-parallel`; 1.2M packets in 2–11 min (14-core) | **Partial** — overlap-bounded; session-state objection unresolved |
| Split by session, not size; silent splitter loss (N7, N8) | Boundary overlap; strict mode | **Gap / risk** — no session-aware partitioning, no split reconciliation |
| Bulk filtering 100 captures (N9) | Single-capture `analyze`; MCP has no object export | **Gap** — no batch dir mode, no filtered pcap export |
| TCP labels mislead; capture artifacts (N10, N16, N19, 1xavohr, 1sw5wm9) | TCP health findings with direction-aware zero-window/retrans correlation; caveats | **Partial** — no one-sided/vantage detector documented; overclaim risk |
| TLS readiness / can't decrypt why (N12) | `tls check` (ClientHello, alerts, keylog match, plaintext frames, plain reasons, QUIC-only exit) | **Addressed** for classic TLS; **Partial** for cloud VoIP/SRTP, QUIC Initial, PQ, session tickets |
| Cloud VoIP / SIP / RTP (N12–N14, 1qjrl86, 1sf33dg, 1qc0iwq) | None deterministic (documented limitation; skill text only) | **Gap** — highest-value missing domain |
| Intermittent / always-on (N15, N16, 1rffbeh, 1sbbpb3) | `capture` CLI: bounded live capture, ring buffer, key-only SSH; CLI-only, requires `--yes`, untested without Npcap/remote hosts | **Partial** — no service/watch mode, no auto-analyze of rotated segments |
| Root cause across layers (N17, N18) | Documented detectors cover DNS/DHCP/ARP/TCP/HTTP; no PMTUD / ICMP "frag needed"/"packet too big" detector found in source (grep, 2026-12-20) | **Gap** — add PMTUD/ICMPv6 PTB detector and "TLS stalls after ClientHello → check MTU" branch; state vantage scope |
| Process attribution (N21, 1s0z1g5) | None (pcap only) | **Gap** — new theme |
| MCP pcap servers (N2, N11, 1tj8v63, 1uqmqmx) | Read-only stdio MCP; no shell; allowlist; typed tools; 14 skills; 2 GB default cap; no live capture/export/keylog from model | **Addressed in design**; **Partial** on large captures (2 GB cap), no Verifier in host mode, no Decode As, interactive `ask` slow on multi-million frames, ledger bloat |
| Learning/practice (N20, N21, 1xym935, 1wrdqlz) | Skills describe how to investigate; reports explain findings | **Partial** — no teach/practice mode |
| Install/permissions (npcap, libwireshark, enterprise Npcap ban) | `doctor` checks Python, TShark, binaries, interfaces, config, keys; capture-setup skill | **Addressed basic**; **Partial** for distro-specific and enterprise-policy cases |
| Filters (6 threads) | `filter` NL→validated display filter with semantics explanation and match count; capture-vs-display warnings | **Addressed**; commoditized — not a moat |
| QUIC/PQ/session tickets (1vupvrc, 1qrrzb7, 1s617b3, 1udlgxp) | QUIC-only exit in `tls check`; no QUIC payload decryption; no PQ/ticket analysis documented | **Gap** |
| Wireless (1qs8xs4) | None deterministic | **Gap** (lower priority) |
| Cost | Free/core local; no subscription scraping; MCP uses host's own login | **Addressed**; no cost pain in sample |

### 8.2 Ranked gaps and concrete fixes

**G1 — Lossless, session-aware large-capture mode with reconciliation (N6, N7, N8, 1usskq5).**
- *Why first:* it defends the headline claim against the strongest technical objection in the sample and against Lossight's indexed find/capture_compare.
- *Fix:*
  1. Add `--partition session`: first pass extracts `tcp.stream`/5-tuple → byte/packet ranges (tshark `-T fields` or a streaming index), assigns every packet to a stream partition, sends complete conversations to workers; stateless traffic (UDP/ICMP/ARP) partitioned by flow hash. Run tshark per partition; never cut a TCP stream.
  2. Add **split reconciliation**: packets read == packets assigned == packets decoded per partition; total == `capinfos` count; non-zero exit on mismatch. Re-run any partition that fails validation whole-file.
  3. For the existing overlap mode: emit a `boundary_state` coverage row listing each stream that crossed a boundary, whether both sides were re-dissected with overlap, and whether any `tcp.analysis.*` finding depends on boundary-spanning state. Auto re-run only boundary streams in `--no-parallel` for whole-stream state (cheap targeted fallback) rather than the whole capture.
  4. Ship a regression fixture reproducing the PcapSplitter TCP-session-reuse collision and the 2.5 GB/1.9M-packet case; publish wall-clock, peak RSS, and packet-count equality vs `tshark -r` on 100 MB / 1 GB / 5 GB captures.
  5. Surface per-finding provenance ("computed within one session partition" vs "whole-file") in report JSON.

**G2 — TCP overclaim prevention + capture-integrity preflight (N10, N16, N19, 1xavohr, 1sw5wm9, 1ueiqc5, 1v9z19q, 1rjvasg).**
- *Why:* the most damaging public competitor failure was false retransmission/dup-ACK counts; one-sided and capture-path artifacts appear in five threads.
- *Fix:*
  1. **Capture integrity preflight** (runs before findings): direction coverage per flow (one-sided?), handshake presence, snaplen truncation, missing ACKs for data, retransmission-without-original, timestamp anomalies, interface drop counters when capture metadata is available. Findings that depend on two-way traffic are withheld or downgraded with a plain reason ("only client→server frames in capture; cannot distinguish loss from capture vantage").
  2. **Sequence-range, SACK-aware classifier**: separate (a) retransmission (same seq range, later frame), (b) spurious retransmission/DSACK, (c) duplicate ACK (pure ACK, no data, same ACK no.), (d) reordering (late segment closes hole before RTO), (e) capture drop (sequence gap with no retransmission and no ACK evidence), (f) zero-window vs congestion-window limited. Count only data-bearing retransmissions; exclude pure ACKs; report rates per direction and per stream.
  3. **"Not observed" language**: when a capture shows zero matching packets (e.g., no Kerberos traffic on 88 while SSPI hangs), report "no packets observed in this capture — capture may be from the wrong vantage" instead of silence or "no issue".
  4. Add a regression test from the iperf case: a clean capture with small application buffer must produce zero retransmission/dup-ACK findings.
  5. L2/L3 context hints: when retransmissions cluster on one host/MAC or one VLAN, mention L2 (STP/MAC flap/duplex/driver) as a hypothesis to test, not a conclusion (N19, 1rjvasg).

**G3 — VoIP/SIP/RTP deterministic pack (N12, N13, N14, 1qjrl86, 1sf33dg, 1qc0iwq, 1wcmtgl, 1whua28).**
- *Why:* 12 new threads, intensity 5, zero coverage today; clear "signaling OK, media broken" pattern; hostile to AI framing, friendly to Wireshark profiles.
- *Fix:*
  1. `sharksleuth voip <pcap>` (or detectors in `analyze`): SIP dialog extraction and ladder (INVITE/100/180/200/ACK/BYE/CANCEL), response-code and retransmission anomalies, registration expiry, SDP-offered vs observed RTP endpoints (NAT/SIP ALG mismatch), per-SSRC RTP stream stats (packets, loss, jitter, out-of-order, duplicate, burst loss/gap duration), RTCP SR/RR loss & jitter, one-way media (RTP in one direction only), codec list vs negotiated, post-200-OK silence ("blank RTP").
  2. Verdict classes: "Signaling completed, media path broken (one-way / no RTP / heavy loss / jitter)" with frame citations; "Insufficient vantage: only one side captured".
  3. Cloud/VoIP-over-TLS branch: detect SIP/TLS (5061), SRTP; run TLS readiness; explain what remains answerable without keys (TLS alerts, registration timing, RTP presence/direction if not SRTP, jitter from RTP headers, ICE/STUN connectivity checks), and what cannot (SIP headers, SDP, SRTP payload).
  4. Package ready-made VoIP display filters/profiles per finding; cite the community's own profile culture (1whua28) rather than selling "AI for VoIP".
  5. Add practice fixtures: one-way audio, jitter, packet loss, failed registration, TLS-hosted SIP (also answers 1rqjmdz).

**G4 — Public evidence pack: sample reports, benchmark, false-positive suite, threat model (N1–N5, N10, N11, 1tj8v63, 1uqmqmx).**
- *Why:* every trust objection in the sample is answered by visible evidence, not claims.
- *Fix:*
  1. Publish 4–6 complete sample reports (Markdown/HTML) on canonical captures: slow app (existing), PMTUD/TLS stall, one-sided capture, dup-ACK-vs-SACK, TLS not decryptable (classic and cloud VoIP), 100-capture batch rollup. Put a sample report link in README and any launch post ("sample report before upload" was an explicit ask).
  2. Publish a reproducible test suite with pass/fail: clean iperf, reordering-only, one-sided tap, capture drop, boundary-spanning TCP stream, PcapSplitter-style 5-tuple reuse, QUIC Initial, PQ key share, TLS resumption mismatch.
  3. Add a deterministic "challenge this finding" command: for each finding, list alternative explanations and the frames that would rule them in/out (ARP duplicate IP/MAC → DHCP range, gratuitous ARP, multiple MACs, VLAN; retrans → capture drop/one-sided; dup ACK → SACK).
  4. Publish a short threat model: tshark subprocess isolation, timeouts/memory caps, no shell, path allowlist, prompt-injection fencing, keylog exclusion, no telemetry; state that malicious pcaps are treated as hostile input.
  5. Versioned releases + changelog + license clarity to counter "unmaintained single-dev project" perception.

**G5 — Always-on / intermittent capture productization (N15, N16, 1rffbeh, 1sbbpb3, 1qc0iwq, 1xavohr).**
- *Why:* 8 threads, intensity 4.5; current `capture` is CLI-only and untested.
- *Fix:*
  1. `sharksleuth watch`: installable user service (systemd/launchd/Task Scheduler) doing ring-buffer capture with explicit size/time/rotation budget, manifest of segments, and automatic `analyze` on each rotated segment; a case-level timeline indexes findings across segments so the failure window is found across files.
  2. `sharksleuth capture-plan "<symptom>"`: proposes vantage, BPF capture filter, snaplen, rotation, duration, and a post-capture analysis command (e.g., "one-way audio Tuesday mornings" → capture at both PBX and edge, rotate 5×100 MB, run voip triage).
  3. Capture-budget guidance for large environments ("13 TB in the morning"): header-only snaplen vs full payload, retention tiers, pre-filter lists.
  4. Test matrix with real Npcap, Linux capabilities/group, macOS ChmodBPF, and a key-only SSH host; label remote/live capture as beta until then.

**G6 — Batch mode, filtered export and cross-capture compare (N9, 1usskq5, 1s483al, 1sx14ox, 1sbbpb3).**
- *Fix:*
  1. `sharksleuth batch <dir>` — parallel per-file `analyze`, rollup index ("top suspicious endpoints/flows", per-file one-liners), resume-safe; optional per-protocol/per-host extraction using editcap/tshark with count reconciliation.
  2. `sharksleuth compare <a.pcap> <b.pcap>` — flows/packets missing, delayed, retransmitted, TTL-changed, endpoints added/removed; useful for before/after, two vantage points (N16), and "did the change fix it".
  3. `sharksleuth stats <pcap>` — throughput/latency/RTT/jitter summary exported as CSV/JSON (answers 1sx14ox without hand-summing bytes).
  4. Optional flow-index sidecar (Parquet/DuckDB or simple columnar JSON) built once during census for fast repeated queries on multi-GB captures; keeps tshark as source of truth for fields it doesn't cover.

**G7 — Modern TLS readiness: QUIC Initial, PQ, session tickets, non-standard ports (1vupvrc, 1qrrzb7, 1s617b3, 1udlgxp, 1y0wfob).**
- *Fix:*
  1. Extend `tls check` to parse QUIC v1/v2 Initial packets (derive Initial keys per RFC 9001 — public — and report version, SNI, ALPN, supported_groups/key_share incl. X25519MLKEM768/hybrid PQ, cipher suites, retry/token presence) and state plainly what cannot be decrypted without secrets.
  2. Report TLS 1.3 session-ticket/resumption indicators visible in handshakes (e.g., repeated full handshakes, ticket lifetime, PSK/resumption mismatch patterns) as hints, with caveats.
  3. Add Decode As to the typed tool surface (already a documented gap) so non-standard-port HTTP/TLS/SIP captures get fields.
  4. Plain-English note when an `http` filter returns nothing: "no cleartext HTTP; traffic is TLS/QUIC on 443".

**G8 — Process/app attribution ingestion (N21, 1s0z1g5, 1wad5kh, 1wgnvgn).**
- *Fix:*
  1. Accept optional host-side attribution exports (ptcpdump/Stratoshark pcaps that embed process metadata; `ss -tunap`/`netstat -ano` snapshots; Windows `Get-NetTCPConnection -OwningProcess`; eBPF/ETW CSV) and join by 5-tuple + time window to label flows/findings with process/app.
  2. Record capture vantage (local host / SPAN / tap / ERSPAN) as report metadata; state when attribution is impossible (SPAN/tap).
  3. Do not run third-party Lua dissectors (security objection in 1wad5kh); stay on tshark-only decoding.

**G9 — MCP server hardening and parity (N2, N11, 1tj8v63, 1uqmqmx, 1py3u5j).**
- *Fix:*
  1. Add an MCP `analyze_capture` tool that runs the deterministic parallel pipeline server-side under policy and returns the bottom line + findings + report artifact path/resource, instead of forcing the host model to page through raw frames; raise/document `--max-capture-mb` and auto-suggest CLI for larger files.
  2. Enforce per-tool response byte/token caps with cursors; log per-call payload sizes so users can see token cost (mcptail's point); keep large tables as artifacts.
  3. Run deterministic validation in host mode always; state verifier status; consider a "verifier-lite" deterministic contradiction check in host mode.
  4. Publish an MCP security note (read-only, no shell, no live capture, no export, keylog never exposed, allowlist) — this is already true; make it visible where MCP users browse.
  5. Keep tool count small and task-shaped; avoid a giant "analyze everything" tool with hidden logic (1tj8v63 comment).

**G10 — Learning/practice mode (N20, N21, 1xym935, 1wrdqlz, 1wk7fxq, 1rituh8, 1rqjmdz, 1s7wyxg).**
- *Fix:*
  1. `sharksleuth teach <pcap>`: guided, task-first walkthrough ("you were asked why the app is slow; start here; try this filter; expected answer shape") grounded in the deterministic triage steps; works offline.
  2. `sharksleuth lab generate <scenario>`: synthetic pcaps with injected faults (PMTUD black hole, one-way RTP, dup ACK vs SACK, capture drop, TLS resumption mismatch, one-sided capture) plus answer key and "diagnose it yourself" mode where the agent validates the user's hypothesis after they answer.
  3. Position as free community/top-of-funnel, not a paid tier; do not compete head-on with Wireshark Labs/WCA training.

**G11 — Doctor expansion (npcap, libwireshark, distro, enterprise policy).**
- *Fix:* extend `doctor` to check Npcap service/install state on Windows, `wireshark` group/capabilities/AppArmor on Linux, ChmodBPF on macOS, Wireshark/tshark version mismatch and library symbol errors, SSLKEYLOGFILE shell syntax pitfalls (without launching browsers as root), and to print a policy note when endpoint capture drivers are disallowed (suggest SPAN/ERSPAN/remote sensor capture instead).

**G12 — Wireless readiness (lower priority; 1qs8xs4, 1shumzq, 1r79vuq).**
- *Fix:* 802.11 readiness check parallel to `tls check`: monitor-mode metadata present, EAPOL/4-way handshake presence, WPA2-PSK vs WPA3-SAE indication, key type supplied, decryption result and plain reasons; do not claim payload analysis when decryption fails.

### 8.3 Positioning implications (short)

- **Never say "Wireshark killer" or "AI analyzes your pcap."** The sample's most hostile reactions target exactly that framing (N3, N13 comments, N1). Say: "a local analyst that runs Wireshark's own tshark, cites frames, and shows what it checked and what it didn't."
- **Lead with the verifier/ledger/coverage story** — it is the only claim that directly answers "how do I know this isn't software error?" (N3, N10, N11).
- **Show, don't tell, on privacy**: sample report before upload, explicit data-flow statement, no telemetry, keylog never leaves CLI.
- **Respect the practitioner's skill**: r/wireshark wants to learn to read packets, not have a chatbot replace them (N1); the teaching mode and frame citations fit that culture; "AI slop" framing (the community's term) is a reputational risk to avoid in copy and launch posts.

---

## 9. Appendix — coding counts and artifacts

### 9.1 Theme counts (new sample, 93 threads; multi-tag)

| Tag | Meaning | Total | Of which cards |
|---|---|---|---|
| AI | AI-assisted analysis, MCP pcap tooling, tool trust | 21 | 8 |
| RC | Root-cause triage / cross-layer / vendor blame | 19 | 7 |
| LEARN | Learning curve, practice, overwhelm | 14 | 3 |
| TCP | TCP labels, latency attribution, capture artifacts | 14 | 6 |
| PRIV | Privacy / security of captures, AI tools, MCP | 13 | 4 |
| VOIP | VoIP / RTP / SIP | 12 | 3 |
| SCALE | Large captures, parallel, bulk/multi-file | 10 | 4 |
| TLS | TLS / QUIC / encrypted traffic | 10 | 1 |
| SETUP | Permissions, install, interfaces | 9 | 0 |
| RPT | Reporting, export, tshark scripting, stats | 8 | 1 |
| LIVE | Intermittent, always-on, capture vantage | 8 | 3 |
| UX | Wireshark UI/UX complexity and bugs | 6 | 1 |
| FLT | Filters / display filters | 6 | 0 |
| REMOTE | Remote / cloud / K8s / Docker capture | 5 | 1 |
| PROC | Process attribution | 4 | 1 |
| WIFI | Wireless | 3 | 0 |
| COST | Cost / licensing | 0 | 0 |

### 9.2 Reproducibility

- Raw pulls: `%TEMP%\opencode\reddit-refresh\posts\*.json` (full pulls), `posts_query\*.json` (keyword queries), `comments\*.json` (61 threads).
- Scripts: `harvest_full.py`, `harvest_query.py`, `arctic.py`, `fetch_comments.py`, `scan.py`, `detail.py`, `coding.py`, `urls.py`; coded thread index: `coded_threads.json` (93 entries with id, card flag, themes, subreddit, date, score, comments, title, URL).
- Arctic Shift endpoints: `/api/posts/search` (`subreddit`, `after`, `before`, `query`, `fields`, `limit`, `sort`), `/api/comments/search` (`link_id`, `fields`, `limit`). Rate limiting produced 422 "Timeout. Maybe slow down a bit" and 429 "Too many requests"; full pulls were retried; multi-word keyword queries were abandoned.

### 9.3 Threads I expected to find but could not (honesty note)

- No 2026 r/wireshark megathread on "Wireshark 5.0" performance or on a new Wireshark release was found; r/wireshark was low-volume (225 posts/year). The pcap questions in this sample are spread across r/Cisco, r/VOIP, r/cybersecurity, r/AskNetsec, r/IPv6, r/mcp and r/sysadmin rather than concentrated in r/wireshark. r/networking was not sampled, so I make no claim about it.
- r/homelab, r/devops, r/kubernetes, r/blueteamsec, r/networking (2026 window) were not fully harvested (archive timeouts on keyword queries; networking not full-pulled because of volume). Claims about those subs would be speculation, so none are made.
- Reddit's own search ranking and live vote counts were not observable; any statement about "what Reddit shows first" is outside this study.
