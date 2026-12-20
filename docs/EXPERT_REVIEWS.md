# Independent Expert Reviews

SharkSleuth was reviewed by four independent, adversarial expert reviewers after the first complete implementation: network engineering, security/evidence integrity, UX/documentation, and code quality/edge cases. Every Critical/High finding and every actionable Medium was fixed and covered by regression tests in `tests/test_hardening.py` or the existing suite. This file records what was found and what changed.

**Disclosure:** all reviewers in this file and in `PRACTITIONER_REVIEWS_2026-12.md` / `INDUSTRY_REVIEWS_2026-12.md` are independent **AI reviewer agents** (run with separate contexts and, for the industry round, GLM-5.3 max / DeepSeek V4.1 Flash max), not human auditors. Their reproductions and tests are real; their verdicts are not a substitute for an external human audit.

## Round 1 verdicts

| Reviewer | Verdict before fixes | Main themes |
|---|---|---|
| Network engineering | Not production-usable yet | Chunk-boundary state, chunk-local prose/stream IDs, benign TLS alerts, ARP claim evidence, TLS alert attribution, DNS retry/slow logic, SYN/RST noise, DHCP NAK details, slow HTTP TTFB/stall linkage, large-mode merge/dedupe |
| Security / evidence | Not production-ready | Case reuse and ledger tail integrity, `verify` re-promotion, malformed Verifier JSON, unvalidated Lead prose, keylog path leakage, credential/payload field extraction, unfenced tool outputs, capture-category validator bypass, truncation/timeout semantics |
| UX / documentation | Good prototype, rough edges | MCP onboarding command and existing allow-dir, default profile dialing Ollama, global `--tshark`, report TOC/ordering, gap counting, inline evidence, console truncation disclosure, keylog errors, capture dry-run, filter rules, `init` mock profile, stale docs |
| Code quality / edge cases | Beta / good prototype | Strict ledger parsing, `ask --json` error envelope, privacy substring bypass, numeric argument validation, exception hygiene, offline `report`, coverage `failed` status, stream/exit-code validation, large-capture `verify`, 0-byte files, MCP notifications/encoding/version negotiation |

## Fixes applied

### Integrity and fail-closed evidence

- **Case isolation:** a non-empty `--case-dir` is refused unless `--resume` is given for the same capture and a valid ledger. MCP case IDs include a UTC timestamp and random suffix.
- **Tamper-evident ledger:** every non-empty JSONL line is parsed strictly for chain verification; corrupt JSON, non-object records, duplicate IDs, and trailing deletions (via the manifest `ledger_anchor`) all fail. `--resume` refuses a broken chain; only `verify` opens a broken-ledger case so it can report failure and write `failed` coverage.
- **Monotonic `verify`:** re-validation can withhold a previously verified finding, but it never promotes a previously withheld finding; such findings are marked `promotion_blocked`. Saved Verifier status is preserved; if verified findings changed after a `passed` verdict, the report downgrades the Verifier status to `unresolved`.
- **Verifier fail-closed:** invalid/missing Verifier JSON, overall `rejected`/`unresolved` (even with per-finding passes), and provider errors withhold all findings. Coverage says so.
- **Validator bypasses closed:** only engine-generated structural findings (`_engine_structural`) may omit frames/queries; model-supplied `category="capture"` findings are rejected. Stream citations require `tcp.stream` values in cited rows. Timed-out queries (exit 124) and any non-zero exit query cannot be cited.
- **Lead Analyst output gating:** answer/next_steps are withheld when second-pass LLM audit does not pass; even on a pass, URLs/control characters are neutralized. String `limitations`/`next_steps` are not iterated character-by-character. Ruled-out items require a real, successful cited query; uncited or fabricated items are dropped. Engine structural findings cannot be dropped or rewritten.
- **Stable, severity-ordered IDs:** findings are renumbered `F-001..` after severity/status sorting before validation/verification and in deterministic/large reports.

### Security, privacy, and tools

- **Keylogs:** missing/empty/malformed keylog files fail cleanly before any case directory is created; keylog paths are redacted (`<KEYLOG>`) from every ledger record; `tls check` uses a temporary case unless `--case-dir` is given and returns non-zero for `not_decryptable`/`handshake_missing`/`quic_only`.
- **Credential/payload extraction blocked:** `query_packets` rejects sensitive fields such as `http.authorization`, `http.cookie`, `http.file_data`, `tcp.payload`, `udp.payload`, `tls.app_data`, and raw data/text fields. `frame_inspect`/`follow_stream` redact common Authorization/Cookie/password lines before storing or returning text.
- **Strict tool arguments:** unknown arguments, non-object arguments, and string booleans (`include_bytes="false"`) are rejected. Time-range filters are validated after insertion and must be finite.
- **Untrusted fencing:** `capture_overview`, `conversation_list`, `coverage_status`, `run_triage`, and every packet-derived tool result carry `untrusted: true` so the agent loop fences them as data.
- **Privacy policy:** local-host checks use strict URL hostname/IP parsing (`is_local_url`); `localhost.attacker.example`, `127.0.0.1.evil.example`, userinfo tricks, and `local_only` labels on cloud URLs are rejected. The example config no longer ships a mock profile or a default cloud/local profile that `ask` auto-dials.
- **MCP protocol:** notifications never receive responses (including unknown methods), unsupported protocol versions negotiate to a supported version, unknown skill resources return `-32602`, stdio reads/writes UTF-8 explicitly (non-ASCII paths work under default Windows encoding), and `--` before server flags is accepted for hosts that insert one.

### Network engineering accuracy

- **Large-capture boundary overlap:** chunks carry boundary context (`min(2000, max(200, chunk/10))` packets on each side, capped at `chunk/4`). Events are anchored to one primary chunk so cross-boundary DNS/DHCP/TCP state is detected once without double counting. State spanning more than twice the overlap across a boundary remains a disclosed limit.
- **Original-frame prose and fields:** large-mode findings rewrite frame references in titles/explanations/evidence, offset embedded frame fields (`alert_details`, `samples`, `nak_frames`, retry responses), strip all chunk-local stream IDs/fields, and never print `stream N`.
- **Merged findings:** per-chunk findings of the same class are merged with summed counts, unioned frames/query IDs, regenerated titles, and capped frame samples (disclosed). Duplicate TLS/DNS/TCP findings are gone.
- **Benign TLS alerts excluded:** `close_notify` (0) and `user_canceled` (90) are excluded from anomaly collection, detection, and `tls_check`.
- **TLS attribution:** alerts are joined to ClientHello SNI and direction (`client_to_server`/`server_to_client`) in both detector fields/explanation and `tls check` output.
- **ARP conflicts:** findings cite the duplicate-detection frame, the earlier conflicting claim referenced by `arp.duplicate-address-frame`, and the conflicting MACs (no unrelated ARP traffic).
- **DHCP NAK:** findings cite the NAK frame(s) and include offered and requested IP addresses.
- **DNS:** responses to retransmitted queries are excluded from slow-resolver findings and explained in the retransmission finding; retransmission counts are consistent across title, fields, and coverage; slow DNS prose cites example frames. Unanswered-query/timeout coverage is explicitly marked `not_run` with a gap.
- **TCP:** zero-window/retransmission correlation is direction-aware (the retransmitting peer must be the zero-window advertiser's counterpart); same-direction co-occurrence is reported only as non-causal overlap. Resets belonging to short-lived SYN-only probe flows are folded into ruled-out context rather than a noisy RST finding. SYN fan-out cites only the earliest probe per candidate destination port and excludes later benign SYNs; candidate query errors/truncation are disclosed in coverage.
- **Slow HTTP:** findings derive TTFB (request to first server data frame) and link TCP zero-window/retransmission events between request and final response, while retaining the `http.time` reassembly caveat.
- **Large-capture `verify`:** parent chunk queries persist scoped re-run metadata (frame-range scoped combined filters, offset frame literals, original embedded frame fields). `verify` re-executes them against the original capture; queries that reference chunk-local `tcp.stream` are explicitly skipped and disclosed rather than silently passed. A chunk size larger than the capture falls back to single-pass analysis and cleans temporary chunks.

### UX, CLI, and reports

- **CLI contract:** numeric bounds (`--chunk-size`, `--workers`, `--max-rows`, `--timeout`, `--max-steps`, `--max-tool-calls`) are validated by argparse; missing/malformed `--script-file`, provider configuration errors, corrupt artifacts, and missing keylogs produce clean errors without tracebacks. `ask --json` emits a JSON error envelope on provider configuration/runtime failure. Global `--tshark`/`--config` work before or after the subcommand.
- **Offline reports:** `sharksleuth report` opens a `SavedCase` from manifest/artifacts only (no capture or TShark required) and rebuilds from `findings.json`/`coverage.json` instead of reusing stale `report-data.json`.
- **Report layout:** HTML shows at-a-glance tiles, a table of contents, and Findings before the deep sections; Markdown has a Contents list. Complete rows with standing caveats no longer count as coverage gaps. Inline evidence rows show frame/endpoint/stream/field details instead of query pointers only. Evidence strings use `Q-00x` without the historical double-`Q` typo.
- **Console:** findings are severity-ordered; frame/query truncation is disclosed (`(+N more; full list in report)`).
- **Filters:** TLS unknown CA → `tls.alert_message.desc == 48`; handshake failure → `== 40`; generic alerts exclude 0/90; numeric HTTP codes (`HTTP 404`, `500 or 503`) are supported; redundant clauses are removed; display commands use double-quote shell quoting.
- **Capture dry-run:** ring buffer prints `disabled` instead of `NonexNoneMB`; local display quoting is double-quote based; basic malformed BPF (`tcp por 80`, unbalanced parentheses, trailing boolean operators) is rejected before execution. Remote SSH command keeps POSIX quoting for the remote shell.
- **TLS check UX:** visible alerts (with SNI/direction), exit-code semantics, temporary case cleanup, and keylog validation are documented and tested.

## Round 2 re-review (after first remediation pass)

The same four reviewers re-checked the fixes. Results:

- **Code quality:** Satisfied — every Round 1 Critical/High/Medium verified fixed; remaining items low-severity edge hardening.
- **UX:** Satisfied (conditional) — every Round 1 blocker verified fixed via CLI/MCP/Claude Code registration; one material large-mode ruled-out contradiction and minor doc/cap nits flagged.
- **Network engineering:** All five High findings fixed; 8/10 Medium fixed; three material large-mode accuracy defects remained (census double-counting overlap, boundary retry-delayed DNS false slow, chunk-negative ruled-out contradiction).
- **Security/evidence:** Critical C1/C2 fixed; remaining material issues in credential extraction/redaction, large-mode `--reverify` ignored, malformed-model type crashes, MCP preflight/size cap, TLS decryption coverage overclaim, and silent truncated-tail handling.

### Round 2 fixes applied

- **Large-mode census exactness:** worker `-z` census taps are now filtered to each chunk's primary frame range (`-z <tap>,frame.number >= lo && frame.number <= hi`); merged protocol/DNS/DHCP/HTTP totals match single-pass analysis exactly (20k check: frame 20,000, DNS 2,392, HTTP 1,311). SYN fan-out uses a bounded whole-chunk SYN-only query so boundary-straddling scans are still detected.
- **Boundary retry-delayed DNS:** retransmission context is taken from all chunk rows (primary + overlap), so a response in chunk 1 to a retransmission in chunk 0's overlap is excluded from slow DNS and reported with the retransmission finding.
- **Ruled-out reconciliation:** chunk-negative "No DNS anomalies" entries are dropped when merged findings contain DNS classes; duplicate ruled-out entries are deduped.
- **Coverage aggregation:** up to 12 distinct applicable results/gaps per check with explicit `(+N more … not shown)` overflow counts; non-applicable chunk results are hidden when other chunks have applicable coverage.
- **`--reverify` in large mode:** `run_analysis(reverify_queries=True)` now passes through to `analyze_large_capture`, which re-executes chunk-scoped queries against the original capture, reports `reverified_queries`/`skipped_queries`, and marks coverage `partial` on skips. `_compare_rows` compares all supplied rows, not only the first 20.
- **Truncated pcap tail:** classic splitter records trailing partial-record bytes; analysis emits a `partial` `Large-capture split integrity` coverage row and gap.
- **Credential extraction/redaction:** blocked HTTP/2/3 `header.value`, URI query/full URI, raw segment/reassembled data fields; `follow_stream` restricted to `ascii`/`utf-8` (raw/hex disabled); `frame_inspect(include_bytes=true)` disabled; ASCII/`tshark -V` redaction now covers `Credentials:` lines, sensitive `Form item` values, and query-string secrets.
- **Malformed model types:** scalar frames in ruled-out items, unhashable drop IDs, non-numeric `checked_findings`, non-list `ruled_out`, and malformed profile `timeout_s` no longer crash; `ask` wraps unexpected investigation errors into deterministic fallback + JSON error envelope.
- **MCP preflight:** `open_capture` rejects non-pcap/pcapng magic files (e.g. `hello` previously misdetected as MP4) and enforces `--max-capture-mb` (default 2048) before hashing/analysis; `Case.create` enforces pcap/pcapng magic globally.
- **TLS honesty:** decryption coverage stays `partial` when no plaintext HTTP was decoded; `tls_check` readiness requires observed plaintext (or reports why not) and exposes `plaintext_http_packets_observed`.
- **Smaller hardening:** resume requires `capture.sha256`; malformed manifest anchor fails cleanly; `findings.json`/`coverage.json` must be arrays; offline report re-checks ledger chain/anchor and discloses failures; remote SSH user/host cannot start with `-`; local capture timeout handled as exit 124; `_bounded_query` reports timeout as truncated; filters no longer append redundant generic `tcp`; `doctor` probes local Ollama/LM Studio endpoints (WARN when unreachable); TLS findings expose top-level streams; SYN field counts short conversations; inline evidence cap raised to 8 with explicit `(+N more cited frame(s))` disclosure.

### Round 3 re-checks

- **Network engineering:** Satisfied — verified primary-scoped census matches single-pass exactly (20k: frame=20,000, ip=19,400, tcp=13,997, tls=2,466, udp=4,384, dns=2,392, dhcp=332, http=1,311), boundary retry-delayed DNS no longer falsely slow, ruled-out contradiction gone, `--reverify` 10/10, truncated-tail disclosure, filter/TLS streams/sample-short counts fixed.
- **Code quality:** Satisfied — 72 tests at the time, malformed profile `timeout_s` clean JSON error, pcapng accepted/rejected correctly, local timeout, anchor/array guards, SavedCase ledger check, `_compare_rows`, large-mode reverify/truncated tail, MCP preflight, disabled raw/hex/include_bytes and redaction verified.
- **UX:** Conditional — all Round 2 items fixed, but found a large-capture SYN regression: whole-chunk SYN query returned up to 5,000 rows while the ledger stored only 500, so F-008's cited frames were missing on a dense 320k capture and validation failed. Fixed by `row_cap=max(row_cap, max_rows)` with `row_cap=5000` for the whole-chunk SYN query; re-ran 320k capture: 10/10 verified, F-008 verified, 0 failed coverage.
- **Security:** Conditional — verified all six Round 2 areas fixed but found two remaining leaks: (1) query-string tokens still passed through allowed `http.request.uri`/`_ws.col.info` fields, findings and ledger; (2) TLS decryption could look verified because of unrelated cleartext HTTP in the same capture. Fixed by: (a) blocking HTTP/2/3 raw header blocks and sanitizing every evidence row (`sanitize_rows`) before ledger/return plus sanitizing validator re-run rows before comparison; (b) `Case.prepare_decrypted` now calls `assess_decryption` (keylog ClientHello-random match + decoded TLS plaintext) and stores `decryption_verified`, `matched_client_randoms`, `plaintext_frames`; TLS coverage and `tls_check.decryptable_now` require that verified result and ignore unrelated cleartext HTTP.

### Round 4 re-checks

- **UX:** Satisfied — re-ran the 320k capture: 10 verified findings, F-008 SYN fan-out verified with all 8 probe frames, Q-005 stores 5,000 rows, 10/10 evidence validation, 0 failed coverage, `verify` 10/10, 73 tests, docs accurate.
- **Security:** Both Round 3 fixes verified (query-token/URI redaction across tools/ledger/findings with reverify passing; TLS decryption verified via keylog match + `tls && (...)` plaintext probe, unaffected by unrelated cleartext HTTP). One last bypass found: non-standard `Authorization: Token ...` headers were not matched by the Basic/Bearer/Digest/Negotiate regex, and OAuth query names such as `client_secret`/`refresh_token`/`id_token`/`accessToken` were not in the query-parameter list.
- **Round 4 fix:** `_AUTH_HEADER_RE` now redacts the entire value of any `(Proxy-)?Authorization:` header regardless of scheme; `_SECRET_PARAM_NAMES` covers OAuth/common secret parameter names; `_QUERY_PARAM_LINE_RE` also redacts `tshark -V`'s `Request URI Query:` line. The URI-token test now uses `Authorization: Token SUPERSECRETTOKEN` plus OAuth query params and asserts none appear in `query_packets`, `frame_inspect`, `follow_stream`, `findings.json`, or `queries.jsonl`, with `verify` passing.
- **Security (Round 5):** Satisfied — independent Token/OAuth repro confirmed zero leaks across tool outputs, findings, ledger, and report data, with `validate_findings(reverify_queries=True)` passing; synthetic Token/AWS4/Hawk/Proxy-Authorization and OAuth parameter redaction verified; TLS decryption honesty spot-check passed.

## Final expert sign-off

All four independent reviewers are satisfied after five rounds:

| Reviewer | Final verdict |
|---|---|
| Network engineering | Satisfied (Round 3; reconfirmed in production re-verification) |
| Code quality / edge cases | Satisfied (Round 3) |
| UX / documentation | Satisfied (Round 4; production re-verification: keep-using, 8/10) |
| Security / evidence | Satisfied (Round 5; post-sign-off adversarial re-verification also Satisfied after V1–V4 fixes) |

**Final regression status:** 98/100 tests pass on the v0.2.0 workspace state (90/90 at the practitioner round; see below).

## Post-sign-off production re-verification

A later, independent adversarial security pass (not the same reviewer) found four additional issues after the five-round sign-off:

1. **Non-HTTP credential leaks (High):** FTP `PASS`, JSON/XML secret values, custom `X-Api-Key`/auth-token headers, uncommon query-parameter names, and secret-looking path segments could pass the HTTP-centric denylist/redaction and reach the model or `queries.jsonl`.
2. **Prompt-injected duplicate JSON (Medium-High):** `extract_json_object` chose the first balanced object, so an echoed hostile Verifier JSON object could override the model's real later verdict.
3. **Optional ledger anchor (Medium):** deleting `manifest.ledger_anchor` allowed a truncated/deleted ledger to verify as intact.
4. **Latent `editcap --inject-secrets tls,<path>` redaction gap (Low):** not reachable through current call sites, but a regression hazard.

Fixes applied in the production-hardening pass:

- `query_packets` now blocks FTP/SMTP request arguments, JSON/XML values, SIP auth, Telnet data, and additional raw value fields.
- `redact_sensitive_text` now redacts FTP `PASS`, `Request arg/parameter` lines, JSON/XML secret keys and values, API-key/auth-token headers, uncommon query parameters (`ses`, `sid`, `sess`), secret-looking path segments, and sensitive key→value pairs in `tshark -V` output.
- `redact_argv` now masks `editcap --inject-secrets tls,<path>` as `tls,<KEYLOG>`.
- `extract_json_object` now requires exactly one JSON object, or exactly one object matching the expected Lead/Verifier schema; multiple matching objects fail closed. `run_agent` passes expected schemas.
- `verify_query_chain` now fails when the manifest anchor is missing or malformed.
- Regression tests cover duplicate-JSON prompt injection, non-HTTP credential redaction/blocking, missing-anchor failure, and corrupt ledger records without an `id` (report/verify no longer crash). The suite contained 79 tests at that point and 90 after the December 2026 practitioner round.

**Security re-verification result:** **Satisfied.** V2 (duplicate-JSON hijack), V3 (missing anchor), and V4 (`tls,<path>` redaction) are fully fixed. V1 was reduced from 8 leaks to 1 in the original 40-probe suite; the remaining JSON-dissector rendering gap and line-protocol evasions were then patched and verified against real tshark rendering (JSON `String value:`/`Key:` member blocks, Redis `AUTH`, tagged IMAP `LOGIN`, generic `X-Secret` headers, and `/session/<token>` paths). A new end-to-end test builds a JSON login pcap and asserts the password is absent from both `frame_inspect` and `follow_stream`. Pattern-based blocklists remain inherently enumerate-and-extend; a per-protocol field allowlist remains the durable future hardening step.

### Post-sign-off production UX/performance re-verification

An independent product verifier re-ran install → investigation for naive, advanced, and AI-client personas. Verdict: **keep-using for deterministic triage and reporting (8/10)**, with these findings:

- **PASS:** clean install/doctor/analyze/report/filter/TLS/MCP/verify; report matches README; 400k and 1.2M captures detect all injected classes with exact frames; credential/prompt-injection controls hold end-to-end.
- **Benchmark variance (Medium):** the verifier's 1.2M run took ~10.8 minutes on a 14-core machine, versus ~2–3.5 minutes in other runs. Documentation was updated to publish a **~2–11 minute observed range** instead of a single "~3 minutes" headline.
- **Corrupt-ledger crash (Medium, fixed):** appending a valid JSON object without `id` crashed `report`/`verify` with `KeyError`. Fixed by normalizing missing/non-string `id` to `""` in `load_queries` while `verify_query_chain` still fails closed; regression test added.
- **Disclosed tradeoffs (not blockers):** Verifier overall-reject withholds all findings by design; `verify` can take longer than analysis; live capture could not be exercised without Npcap; no example keylog ships; `ask` exits 0 with a fully withheld/degraded report.

### Post-sign-off production network re-verification

An independent network engineer re-ran the large-capture claims with real TShark:

- **1.2M-packet analyze:** 195.65 s wall (183.5 s engine), 12×100k chunks, 8 workers, ±2000 overlap, 0 failures, **10/10 findings verified**, every cited frame matched the generator manifest exactly.
- **20k single-pass vs parallel:** identical findings and identical census totals/bytes; parallel ~2× faster under load; no overlap double-counting.
- **Independent adversarial boundary capture (10k, 5k chunks):** TLS SNI/direction attributed across the boundary, ARP both MACs/claim frames, 8-port SYN scan split across boundary detected once, benign close_notify excluded, parallel ≡ single-pass.
- **`verify` on 1.2M:** 10/10 findings, 11 chunk-scoped queries re-executed against the original capture, 0 skipped, chain intact; took ~22 minutes (documented).
- **Verdict:** production-usable for enterprise captures of this class; no material accuracy bugs found.

### Post-sign-off performance/load re-verification

A dedicated performance verifier ran 15 analyze runs, 2 verify runs, and 2 offline report regenerations across 20k, 320k, and 1.2M captures:

- **Default 8×100k configuration:** every run exited 0 with 0 chunk failures, exact original-frame citations, deterministic findings, and bounded output (42 KB Markdown, 4 MB merged census, ~40 MB case dir at 1.2M).
- **Measured throughput:** ~3,400–3,800 packets/s end-to-end when idle; 1.2M took ~7.5–10 min on a loaded box and an estimated ~2.5–4 min idle. Peak RSS scaled with workers (~464 MB at 1 worker, ~1.5 GB at 8, ~2.1 GB at 12).
- **`verify`:** 320k ≈147 s; 1.2M ≈24 min under load because cited queries re-read the original capture serially.
- **Found high-severity tuning bug:** at `--chunk-size 200000`, the fixed 5,000-row SYN-only query truncated before a mid-chunk scan and the SYN fan-out finding was lost. Fixed by scaling the SYN row cap with chunk size (`max(5000, min(50000, chunk_packets // 4))`) and disclosing the exact cap on truncation. Verified after the fix on a fresh 320k capture with 200k chunks: 10/10 findings verified, SYN fan-out F-008 present with exact frames, SYN coverage `complete`.
- **Ledger scaling:** the evidence ledger grows with anomaly density (~36 MB at ~3% anomaly rows on 1.2M; potentially hundreds of MB on very dense HTTPS/retransmission captures). Documented as a known limit.
- **Recommendation:** default 100,000-packet chunks and workers ≈ min(cores/2, chunks) are the safest production settings; avoid very large chunk sizes on SYN-dense traffic without spare RAM.

## Remaining known limitations (disclosed in-product)

- Large-capture boundary context is bounded; a flow whose request/state is more than `2 * overlap` packets before its response across a chunk boundary may still be missed. Run `--no-parallel` for strict whole-file state on such captures.
- Unanswered DNS queries without retransmission and SYN failures outside fan-out patterns are not separate detectors; coverage marks these `not_run` with a gap.
- MCP host mode cannot run the server-side LLM Verifier; server-rendered MCP reports state this.
- QUIC/HTTP3 payload decryption, VoIP/RTP, 802.11, and OT protocol detectors remain out of scope for this release.
- The deterministic validator checks citations and query re-execution; semantic correctness of LLM prose still depends on the second-pass LLM Verifier and human review.

## Practitioner reality-check round (December 2026)

Five independent practitioner-persona agents (senior enterprise network engineer, SOC/IR security engineer, junior NOC engineer, independent consultant/architect, cloud/network SRE) ran the tool end-to-end on example and generated captures and gave harsh daily-use verdicts:

| Persona | Verdict | Score |
|---|---|---|
| Senior network engineer | Conditional | 6/10 |
| SOC / incident response | Conditional | 5/10 |
| Junior NOC engineer | Conditional | 6/10 |
| Independent consultant / architect | Conditional | 5/10 |
| Cloud / network SRE | Conditional | 6.5/10 |

Common reproduced blockers and the fixes applied in this round:

- **Offline `filter` silently wrong** (all five): plural codes (`HTTP 500s` → `http`), ignored thresholds (`2 seconds` → `0.5`), dropped stream scope, dropped second IP, dropped `.ru` suffix, raw display filters mangled (`tcp.port == 443` → `tcp`). Fixed with a scope-preserving rule rewrite, raw filter passthrough after validation, fail-closed unmappable requests, and `filter --examples`.
- **Credential leak via `urlencoded-form.value`** (SOC): confirmed in `query_packets` and `queries.jsonl`. Fixed by blocking `urlencoded-form*` and `mime_multipart.*`.
- **Artifacts not tamper-evident** (SOC): edited `findings.json`/`coverage.json` passed `verify` and `report`. Fixed with `manifest.artifact_anchors` SHA-256 hashes; `verify` fails closed (exit 1), `report` fails closed (exit 2) unless `--allow-modified` (disclosed).
- **Verifier echo-prose bypass** (SOC): echoed pass object followed by "Actually I reject this finding" was accepted. Fixed: the unique schema-matching object must be the final non-whitespace content.
- **Inconsistent `--json` errors, silent offline fallback, no CI gate** (SRE): uniform JSON error envelope, unknown `SHARKSLEUTH_PROFILE` fails closed, `--require-llm`, `--fail-on` exit 3, `tls check --fail-on-alerts` exit 3, `skills --json`, `capture` refusal exit 2, chunk-flag warning.
- **Report accuracy/UX** (consultant/junior): UTC `First/Last packet (UTC)` via `capinfos -S`, TCP capture-gap coverage + explanation (frame 8 `Previous segment not captured`), zero-window reopening frame/duration (frame 21 → 37, 0.936 s), TLS keylog next steps (`SSLKEYLOGFILE`), Wireshark-not-on-PATH note.
- **Orphan case dir** on invalid `--profile`: profile is resolved before case creation.

Full details, evidence, and remaining backlog: `docs/PRACTITIONER_REVIEWS_2026-12.md`. Fresh Reddit refresh (13,520 archived posts, 93 new threads coded): `research/raw/05-reddit-refresh-2026-12.md`. Headline changes: AI trust backlash ("AI tool graveyard", "vibe coded slop", competitor false-positive counts), direct competitor Lossight (r/mcp, 2026-12-14), "split by session, not size" objection to packet-count chunking, VoIP/RTP as the biggest unaddressed domain, and privacy/"sample report before upload" as a precondition.

**Final regression status after this round:** 90/90 tests collected; full-suite result recorded in the final delivery note. Reviews remain independent reviewer agents, not external human auditors.

## v0.2.0 industry-review hardening (December 2026)

Six additional industry reviewers (enterprise network architect, security architect/SOC manager, SRE/platform lead, OSS product/DevRel, VoIP/UC engineer, industry fact-checker) were run on GLM-5.3 max and DeepSeek V4.1 Flash max. Their recommendations and the implemented/deferred split are in `docs/INDUSTRY_REVIEWS_2026-12.md`.

Implemented in v0.2.0:

- **Repo/distribution trust:** LICENSE, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, GitHub Actions CI/release/security workflows, Dockerfile, SBOM generator, repo-hygiene scanner, issue/PR templates, sample reports, threat model, false-positive suite, reproducible benchmark, real-provider eval.
- **Security:** sanitized subprocess environment (no provider tokens/signing keys/keylog path to Wireshark tools), redirect refusal (no auth forwarding), literal `api_key` and non-loopback `http://` rejection, `local_only` default, `report-data.json` anchor, optional HMAC-SHA256 keyed ledger/anchors, `urlencoded-form*`/`mime_multipart.*` blocking, echo-prose Verifier fix, "second-pass LLM audit (Verifier)" relabeling.
- **Workflows:** `batch`, `compare`, SARIF 2.1.0, JUnit XML, `--client/--engagement/--analyst/--scope` report metadata, capture-integrity preflight (one-sided TCP flows, small snaplen).
- **Real-provider bug fix:** Lead refinement now preserves deterministic candidates' validator-verified citations (first production DeepSeek run withheld valid findings; re-run passed with all findings reported). Documented in `docs/REAL_LLM_EVAL.md`.
- **Tests:** 97 collected (full-suite result recorded in the final delivery note).

Still explicitly deferred: session-aware lossless splitter, multi-capture joint inference, VoIP/routing packs, always-on watch, SSO/RBAC/KMS/WORM, external human audit, 5 GB real-capture benchmark.
