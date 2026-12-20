# SharkSleuth Architecture

## 1. Decisions (locked after the expert panel)

| Decision | Choice | Why |
|---|---|---|
| Language | **Python 3.11+, stdlib-first** | TShark does the heavy decoding; Python gives fastest iteration, easy contributor access, MCP/provider plumbing, and testability. Rust adds no benefit for an orchestration layer whose bottleneck is TShark startup/full-file scans. |
| Agent workflow | **Own explicit minimal loop** (Lead → deterministic validator → fresh-context Verifier) | The workflow is linear and evidence-coupled. LangGraph/Agents SDK add dependency and API churn without helping deterministic validation. Every state transition is persisted in the case workspace. |
| LLM integration | **Provider-neutral adapters** (OpenAI-compatible Chat/Responses, native Anthropic, Mock) | Users can bring API keys, OpenRouter, local Ollama/LM Studio/vLLM, or use the MCP server inside their existing AI client. |
| Tool surface | **Typed read-only tools, no raw shell** | Eliminates argv/flag injection and gives every result a stable schema with counts/truncation/provenance. |
| Large captures | **Single-pass census+evidence; automatic overlap-aware parallel chunks for ≥300k packets** | TShark startup/full-pass cost dominates; one pass + parallel chunks cut 1.2M-packet analysis from >10 min to a measured ~2–11 min range on 14-core Windows machines, depending on disk/CPU/load. |
| Verification | **Deterministic validator is mandatory; LLM Verifier is an independent second gate** | LLMs miscount and overclaim; code must check citations, hashes, and query rows. The Verifier catches semantic overreach. |

## 2. Component map

```
CLI (cli.py) ──┬──> Case (case.py) ──> manifest.json / queries.jsonl / coverage.json / findings.json / artifacts
               ├──> analysis/pipeline.py
               │      ├── census.py       one TShark pass: -z taps (all frames) + -Y rows (anomalies)
               │      ├── detectors.py    deterministic findings (TCP/DNS/TLS/DHCP/ARP/HTTP/security)
               │      ├── evidence.py     validator: hash chain + frame/stream citations + optional query re-run
               │      └── report.py       Markdown / self-contained HTML / JSON
               ├──> large_capture.py      split -> parallel workers (same pipeline) -> merge original frames
               ├──> agent/loop.py         Lead tool loop -> validator -> Verifier tool loop -> withhold/pass
               │      ├── agent/providers.py
               │      ├── agent/prompts.py
               │      └── tools.py (ToolRegistry, 16 typed tools)
               ├──> mcp_server.py         stdio JSON-RPC MCP; open_capture + typed tools + case_report + skill resources
               ├──> filters.py            rule-based/LLM filter builder -> validate -> count matches
               ├──> tls_readiness.py      keylog/ClientHello/decryption readiness
               ├──> capture.py            bounded dumpcap / key-only SSH plan + execution (CLI only)
               └──> doctor.py             environment/permission/provider checks
```

`skillpack.py` loads the 14 bundled skills under `skills/`; `large_capture.py` uses `analysis` directly in worker threads.

## 3. Data flow: `analyze`

1. **Case creation** (`Case.create`): hashes capture, runs `capinfos -TmQ -K`, records TShark version/features/tool paths in `manifest.json`.
2. **Optional decryption** (`--keylog`): `editcap --inject-secrets tls,...` creates `working/decrypted-<hash>.pcapng`; original is untouched; keylog path is redacted from logs.
3. **Census + anomaly rows** (`run_census` → `run_census_with_rows`): one TShark invocation:
   ```
   tshark -n -q -r <capture> -Y <ANOMALY_FILTER> -T fields -E header=y -E separator=, -E quote=d -E occurrence=f \
     -e <41 fields> \
     -z io,phs -z expert -z conv,tcp -z conv,udp -z endpoints,ip -z io,stat,1 -z dns,tree -z dhcp,stat -z http,tree
   ```
   - `-z` taps ignore top-level `-Y`, so they cover **every frame**.
   - `-T fields` honors `-Y`, so only anomaly rows are emitted.
   - The parser splits CSV rows from tap text, then parses each tap with dedicated parsers.
   - The combined query is logged with all rows (row cap 60,000) and `matched/returned/truncated`.
4. **Detectors** (`run_detectors(..., prefetched=...)`) consume the prefetched rows, so TCP/DNS/TLS/DHCP/ARP/HTTP detectors add **zero** full-file passes. SYN fan-out uses the full-file TCP conversation census and runs one targeted SYN query only when a candidate pair appears.
5. **Validator** (`validate_findings`): checks query-chain hash, query IDs, frame/stream citations against cited query rows, and (when requested) re-executes cited field queries and compares rows. It attaches `verified` and `validator` to every finding.
6. **Reports** (`assemble_report_data` → `write_reports`): only `verified` findings appear in the findings section; withheld findings are listed in limitations; verifier status `not_run` is shown for deterministic mode.

## 4. Evidence contract

### 4.1 Query ledger (`queries.jsonl`)

Each record contains:

```json
{
  "id": "Q-001",
  "tool": "tshark census+evidence",
  "argv": ["tshark", "-n", "-q", "-r", "capture.pcap", "-Y", "...", "..."],
  "exit_code": 0,
  "duration_ms": 8452,
  "started_at": "2026-12-19T...",
  "stdout_sha256": "...",
  "summary": "Full-file census + anomaly rows: ...",
  "matched": 663,
  "returned": 663,
  "truncated": false,
  "error": null,
  "rows": [{"frame.number": "21", "tcp.stream": "0", "...": "..."}],
  "actor": "engine",
  "prev_hash": "",
  "chain_hash": "..."
}
```

`chain_hash = sha256(prev_hash + "\n" + canonical_json(record_without_chain_hash))`. `Case.verify_query_chain()` re-reads every non-empty JSONL line strictly, rejects corrupt/non-object records, duplicate IDs, broken `prev_hash`/`chain_hash`, requires a present/well-formed `manifest.ledger_anchor`, and compares the final count/hash to it (detecting trailing deletion/truncation; a missing or malformed anchor fails verification). Non-empty case directories are never reused without `--resume` for the same capture and an intact chain. This detects accidental/naive tampering; it is not a cryptographic defense against a local writer who rewrites both the whole chain and the manifest anchor.

**Artifact anchors (`manifest.artifact_anchors`).** `Case.write_findings()` and `write_coverage()` store `findings_sha256`/`coverage_sha256` in the manifest after each write. `check_artifact_anchors()` compares the current files against those hashes. `verify` checks anchors before any query re-execution and fails closed (exit 1, `artifact_anchors_ok: false`) if either differs; offline `report` fails closed (exit 2) unless `--allow-modified` is passed, in which case a limitation discloses the mismatch. Anchors are unkeyed like the ledger.

### 4.2 Coverage ledger (`coverage.json`)

Each row: `{check, scope, status, result, gap}` where status ∈ `complete | partial | not_applicable | not_run | failed`. Examples:

- `Protocol hierarchy` — complete, all frames.
- `TLS analysis` — partial when TLS is encrypted/not decrypted; gap states plaintext was not inspected.
- `TCP flags` — partial if combined rows truncated; gap states sample limits.
- `TCP capture gaps (previous segment not captured)` — complete/partial; cites `tcp.analysis.lost_segment` frames so retransmission findings disclose capture artifacts (single-pass detectors also query zero-window lifecycle frames to report the reopening frame and duration).
- `Evidence validation (deterministic)` — complete/failed with pass count and chain status.
- `Second-pass LLM audit (Verifier)` — complete/failed/partial/not_run with verifier status.

### 4.3 Finding shape

```json
{
  "id": "F-001",
  "title": "...",
  "severity": "critical|high|medium|low|info",
  "category": "tcp|dns|tls|dhcp|arp|http|security|capture|general",
  "confidence": 0.8,
  "status": "confirmed|likely|unresolved|ruled_out",
  "explanation": "...",
  "frames": [21, 34, 36],
  "streams": [0],
  "fields": {"zero_window_frames": 3},
  "evidence": ["frame 21 | 10.0.0.10:50000 -> 10.0.0.20:80 | stream 0 | zero_window=1", "Q-001: zero-window rows"],
  "query_ids": ["Q-001"],
  "limitations": ["..."],
  "recommendation": "...",
  "verified": true,
  "verifier_note": "",
  "validator": {"result": "pass", "reasons": [], "checked_frames": 3, "reverified_queries": []}
}
```

Rules enforced by code:

- Non-structural findings must cite ≥1 frame and ≥1 existing query ID. The only exemption is an engine-generated finding carrying the trusted `_engine_structural` marker (empty capture, out-of-order timestamps); agent/model findings never carry it.
- Every cited frame must appear in the rows of a cited query (or the finding is withheld).
- Every cited stream must be verifiable: cited rows must contain `tcp.stream` values, and each cited stream must be present.
- Cited queries must have exit code 0 (not failed or timed out/124). Truncated queries are allowed only as bounded prefixes and disclose truncation.
- Re-execution (when enabled) must reproduce the same frame set and first-20-row field values for targeted queries. For combined census+evidence queries (or findings citing only those), the validator runs a fresh frame-existence re-check (`frame.number == N || ...`) logged as a `validator` query and reported as `frame_recheck`; if `reverify_queries=True`, the re-runner also re-executes combined queries when scoped `meta.filter`/`meta.fields` are available (used by large-capture parent records). Queries marked `non_reverifiable_reason` or lacking metadata are recorded in `skipped_queries` and disclosed (coverage becomes `partial`), never silently claimed as re-executed.
- `verified` is set only by the validator; the Verifier can clear it, never set it. `verify` can also only clear, never promote a previously withheld finding.

## 5. Agent loop

```
Lead (LLM) ── tools ──> ToolRegistry ──> TShark / cached census / case artifacts
   │ final JSON: answer, findings, drop_finding_ids, ruled_out, next_steps, limitations
   ▼
_merge_lead_findings (refine candidates by id; structural findings protected; new findings normalized)
   ▼
sanitize finding prose + renumber F-001.. by severity/status
   ▼
validate_findings(reverify_queries=True)   # deterministic gate
   ▼
Verifier (fresh LLM, read-only tools) ──> overall verdict + per-finding pass/reject/unresolved
   ▼
_apply_verifier: fail closed unless overall=passed AND every finding explicitly pass
   ▼
report (verified only; withheld listed in limitations; verifier status badge)
```

- **Tool-call budget:** default 10 Lead turns / 20 tool calls; Verifier 6 turns / 12 tool calls; `max_steps >= 1`, `max_tool_calls >= 0` enforced in CLI and loop.
- **Untrusted data:** any tool result with `untrusted=True` is serialized with a random-nonce `<untrusted_packet_data>` fence and instructions to treat it as data. Prompt-level fencing is hygiene; capability limits (typed tools, no shell, no export, path allowlist) are the real enforcement.
- **Prose gating:** Lead answer/next_steps are withheld unless the Verifier passes; links/control characters are neutralized even on a pass. Ruled-out items require a successful cited query; uncited/fabricated items are dropped. Finding evidence uses inline rows from cited query rows (frame, endpoints, stream, protocol fields).
- **Trace:** `agent-trace.json` stores tool name, truncated arguments, ok/error, query IDs, timing, usage; never packet payloads or secrets.
- **Failure handling:** malformed tool calls return `{ok:false, error, hint}` and the loop continues. Invalid final JSON from the Lead keeps deterministic findings and is disclosed. Invalid, duplicate, or schema-ambiguous Verifier JSON, an echoed schema object followed by contradicting non-whitespace prose (the unique schema-matching object must be the final content), overall rejection/unresolved, or Verifier provider errors withhold all findings. Provider configuration/runtime failures return a JSON error envelope under `--json` and deterministic fallback reports.

## 6. MCP server

- Stdio, newline-delimited JSON-RPC 2.0, explicit UTF-8 on stdin/stdout (works with non-ASCII paths under default Windows encoding). Methods: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/read`.
- JSON-RPC notifications (any method starting with `notifications/` or any request without an `id`) never receive a response, including unknown methods. Unsupported `protocolVersion` values negotiate to a supported version (`2025-06-18`, `2025-03-26`, `2024-11-05`).
- `tools/list` always advertises the full catalog (18 tools) regardless of whether a capture is open. Unknown skill URIs return `-32602` (not an internal error).
- `open_capture` validates path against existing `--allow-dir` roots, runs a cheap preflight (classic pcap/pcapng magic + `--max-capture-mb`, default 2048), creates a new unique MCP case, runs deterministic triage, and binds `ToolRegistry` to that case. Non-capture files (e.g. MP4/text auto-detected by capinfos) are rejected before hashing.
- No `run_tshark`, `export_objects`, `capture_start`, `decrypt_with_keylog`, `redact_capture`, or `slice_capture` tools are exposed. `load_skill` and skill resources are read-only bundled data.
- `case_report` renders from validated deterministic findings; it does not claim the LLM Verifier ran. `open_capture` output is marked `untrusted` because it includes packet-derived strings.
- Logs go to stderr only; stdout is reserved for protocol messages.
- CLI accepts `sharksleuth mcp -- --allow-dir <dir>` (hosts that insert an extra `--`) as well as the normal form.

## 7. Large-capture parallel mode

1. If `packets >= 300,000` and parallel is not disabled:
   - classic little-endian pcap → stdlib streaming splitter writing each chunk with **boundary overlap** (`overlap = min(2000, max(200, chunk/10), chunk/4)` packets on each side);
   - otherwise `editcap -r <in> <out> <start>-<end>` per chunk range (overlap-aware).
   - If the split yields fewer than two chunks (e.g. chunk size > capture), the splitter cleans up and raises; the pipeline falls back to single-pass mode.
2. `ThreadPoolExecutor` runs `_worker` per chunk (default 8 workers, 100k packets/chunk, max 12 workers). Each spec carries `offset`, original primary range, and local primary range.
3. Each worker runs its own `Case` + `run_census(tap_filter=primary_frame_range)` + `run_detectors(primary_range=...)` + validator. `-z` census taps are scoped to the chunk's primary frame range (`-z <tap>,frame.number >= lo && frame.number <= hi`) so merged totals are exact; anomaly rows still cover the whole chunk. Detectors treat rows inside the primary range as owned events and overlap rows as context only (DNS request before a boundary, retransmission before a boundary, DHCP transaction context, TCP state after a boundary). This makes cross-boundary slow DNS/retry-delayed DNS/slow HTTP/DHCP NAK events appear once, not duplicated or falsely incomplete.
4. Worker results: frame numbers and embedded frame fields are translated to original numbers; `_ws.expert.message` frame references are rewritten; `frame.time_relative` is renamed `chunk_local_time_relative`; `tcp.stream` is renamed `chunk_local_tcp_stream` in rows and stripped from finding fields/prose; prose frame references are rewritten and stream references replaced with generic flow wording.
5. Parent re-logs cited chunk queries with offset rows (row cap 100,000) and maps query IDs. It persists scoped `meta.filter`/`meta.fields` for `verify` / `--reverify`:
   - combined census+evidence queries → `ANOMALY_FILTER && frame.number >= lo && frame.number <= hi`;
   - targeted filters without `tcp.stream`/non-equality frame comparisons → frame literals offset and wrapped in the chunk's original frame range;
   - filters depending on chunk-local `tcp.stream` or other frame comparisons → `non_reverifiable_reason` so `verify` skips and discloses them.
6. Per-chunk findings of the same detector class are merged by `_merge_key`: numeric counts summed, list/dict fields unioned, frames/query IDs unioned, titles and class-specific explanations regenerated from merged fields, representative frames capped at 24 (disclosed). Chunk-negative ruled-out entries (e.g. "No DNS anomalies") are dropped when another chunk produced a finding of that class; duplicate ruled-out entries are deduped. The merged set is renumbered `F-001..`, validated against the parent ledger (honoring `reverify_queries`), sorted, and renumbered again.
7. Per-chunk primary-scoped censuses are merged: protocol hierarchy (non-Ethernet-safe frame totals), expert items/counts, conversations (sum frames/bytes, max duration), endpoints, DNS/DHCP/HTTP totals, top I/O peaks — no overlap double-counting. SYN fan-out uses a bounded whole-chunk SYN-only query whose row cap scales with chunk size (`max(5000, min(50000, chunk_packets // 4))`, logged with the same `row_cap` so cited probe frames are retained in the ledger even on dense chunks) and anchors findings to the primary owner of the first probe.
8. Coverage gets a `Parallel large-capture analysis` row (disclosing overlap, anchoring, and the `2*overlap` limit) plus aggregated per-check rows: up to 12 distinct applicable results/gaps per check with explicit overflow counts (`+N more`) and no silent truncation; each finding carries the limitation that stream IDs are omitted. A truncated final classic-pcap record produces a `partial` `Large-capture split integrity` row with trailing byte count.
9. Chunks and sub-cases are deleted unless `--keep-chunks`; cleanup also runs on exceptions.

**Performance characteristics (measured):** end-to-end throughput is roughly 2,600–3,800 packets/s on large captures (≥300k) depending on machine load, with ~150–250 MB RSS per active TShark census worker plus merge overhead; peak memory therefore scales with worker count, not capture size. Small captures are dominated by fixed TShark passes: a 20k capture took 23–41 s (~480–860 pkt/s effective). A 320k capture took 106–123 s under load. A 1.2M capture took 199.45 s in the v0.2.0 checked-in run (`docs/BENCHMARKS_1M.json`, 10/10 verified). A real 5 GB capture has not been benchmarked and would likely take hours. The parent evidence ledger grows with anomaly density (about 36 MB for the 1.2M synthetic capture at ~3% anomaly rows, but potentially hundreds of MB on very dense HTTPS/retransmission captures). `verify` re-executes cited queries serially against the original capture and can cost roughly as much as another full analysis; budget accordingly.

**Known structural limitation:** chunking is by packet count with bounded overlap, not by complete TCP session. The December 2026 Reddit refresh surfaced "split by session, not size" as the sharpest technical objection; a lossless session-aware splitter (partition complete TCP streams, reconcile packet counts with non-zero exit on mismatch, re-run only boundary streams single-pass) is future work. Until then, `--no-parallel` is the strict whole-file-state option.

**Why chunking?** TShark startup/full-pass overhead is high; sequential 9-pass analysis on 1.2M packets exceeded 10 minutes. Single-pass combined census+evidence plus parallel chunks brought the same file to a measured ~2–11 minute range on 14-core Windows machines (disk/CPU/load dependent). Frame citations stay exact; stream IDs and per-chunk relative times are omitted/renamed and disclosed. Boundary overlap adds a bounded amount of context work; flows spanning more than twice the overlap can still be missed and this is disclosed.

## 8. Security boundaries and threat model

| Asset / boundary | Control |
|---|---|
| Shell / argv | `subprocess` argv lists, `shell=False`; no model-supplied argv; fixed tool handlers. |
| Capture paths | CLI takes explicit path; MCP requires `--allow-dir` and canonicalizes/resolves; rejects outside paths. |
| Export objects | CLI/engine only, new subdirectory under case `exported/`, protocol allowlist, refuses existing/outside paths, never inline bytes, records hashes. Not exposed to agent/MCP. |
| Keylogs | CLI `--keylog` only; path never in tool schemas; decrypted working copy marked sensitive; keylog path redacted in logs. |
| Prompt injection | Packet-derived tool data fenced as untrusted; system prompts forbid following instructions in data; no active/exfil tools in the agent surface; no caller-chosen paths/URLs; LLM-authored report prose is gated and URLs/control chars neutralized. |
| Parser attack surface | Use a current Wireshark release (5.0.1/4.6.11 tested; 4.2.2 exercised in Linux Docker/CI); run analysis as normal user; TShark gets untrusted captures with a sanitized environment; no Lua/plugins loaded from capture dirs; recommend sandboxing for hostile captures. |
| Live capture | CLI only, bounded, requires `--yes`, rejects shell chars, never exposed to MCP/LLM. |
| Secrets in reports/logs | API keys never logged; keylog paths redacted (`<KEYLOG>`, including `editcap --inject-secrets tls,<path>`); sensitive `query_packets` fields blocked (Authorization/Cookie, HTTP/2/3 `header.value`/header blocks, URI query strings, raw TCP/UDP/TLS segment/reassembled data, FTP/SMTP request arguments, JSON/XML values, SIP auth, Telnet data, `urlencoded-form`, `urlencoded-form.key`/`urlencoded-form.value`, `mime_multipart.*`); every evidence row is passed through `sanitize_rows` (query-string tokens, auth/API-key/auth-token/generic secret headers, FTP `PASS`, Redis `AUTH`, IMAP `LOGIN`, JSON/XML secret keys/member values, form secrets, secret-looking path segments including `/session/`) before ledger/return, including `http.request.uri` and `_ws.col.info`, and validator re-runs apply the same sanitization before comparison; `follow_stream` limited to ascii/utf-8 (raw/hex disabled); `frame_inspect(include_bytes=true)` disabled; ASCII/`tshark -V` previews redact Authorization/Cookie/Credentials/Form-item/query-string/FTP/JSON secrets. MCP `open_capture` enforces a pcap/pcapng magic preflight and `--max-capture-mb` cap (default 2048) before hashing/analysis. Field policy remains a denylist, not a per-protocol allowlist. |
| TLS decryption claims | `Case.prepare_decrypted` calls `assess_decryption` after editcap injects secrets: ClientHello randoms are matched against the keylog and plaintext HTTP frames on frames that also carry the `tls` layer (`tls && (http.request || http2.headers.method || http3.headers.method)`) are counted; only `decryption_verified = matched>0 and plaintext>0` allows TLS coverage `complete` or `tls_check.decryptable_now=True`. Unrelated cleartext HTTP elsewhere in the capture is never counted as decrypted TLS; `check_tls_readiness` uses the same filter and requires a keylog match. |
| Subscription credentials | Not handled at all; no cookie/session-token/credential-file parsing. |

Residual risks: a malicious local administrator can rewrite both ledger and chain; TShark dissector 0-days are possible (patch and sandbox); LLM reasoning errors remain possible (Verifier + validator + human review); MCP host chat prose is outside server validation.

## 9. Provider layer

`create_provider(profile)` selects:

- `OpenAICompatibleProvider` — `POST {base_url}/chat/completions`, tools wrapped in `function`; parses `tool_calls`.
- `OpenAIResponsesProvider` — `POST {base_url}/responses`, flat function tools, `function_call`/`message` outputs.
- `AnthropicProvider` — native `POST {base_url}/messages` with `x-api-key` + `anthropic-version`; tool_use/tool_result blocks.
- `MockProvider` — scripted queue for tests/offline demos.

Transient 429/5xx/timeouts retry up to 2 times with bounded backoff; other 4xx fail fast; errors are sanitized (API keys scrubbed). `privacy` policy blocks cloud profiles for `confidential`/`local_only` captures.

## 10. Testing strategy

- **Unit:** models, filters, config privacy (spoofed local hostnames), capture plan safety/BPF validation, skill manifest, report XSS escaping, TOC/gap counting.
- **Fixture integration:** six deterministic synthetic captures with TShark 5.0.1; expected findings/frames/categories; query chain; validator; report generation.
- **Hardening (`tests/test_hardening.py`):** case reuse, strict ledger tamper/truncation/null lines, monotonic `verify`, malformed/rejected Verifier fail-closed paths, Lead sanitization, validator bypass rejection, keylog validation/redaction, privacy spoofing, credential field blocking, MCP notifications/negotiation/Unicode, CLI error contracts, offline/stale report rebuild, filter rules, capture dry-run, network edge cases (DNS retry-vs-slow, DHCP NAK details, ARP claims, benign TLS alerts, SYN/RST noise, zero-window direction, slow HTTP TTFB/stall, large-mode boundary DNS/DHCP).
- **Agent:** MockProvider pass/reject/fabricated-citation/malformed-tool paths; real local HTTP OpenAI-compatible server end-to-end.
- **MCP/CLI:** stdio protocol, tool list, allowlist denial, resources, report, analyze/filter/tls/doctor/capture dry-run.
- **Large mode:** 20k enterprise capture split into 4 chunks with overlap; verifies original frame mapping, class merging, no stream/local-frame leakage, and scoped `verify` re-execution.
- **Practitioner fixes (`tests/test_practitioner_fixes.py`):** scope-preserving filters + raw passthrough, form-field blocking, artifact anchors (findings/coverage tamper fail closed; `--allow-modified` discloses), verifier echo-prose rejection, uniform `--json` error envelopes, `--fail-on`/`--fail-on-alerts` exit 3, `--require-llm`/bad-env-profile fail-closed, TLS next steps, UTC timestamps, TCP capture-gap coverage, zero-window release frame/duration.
- **Manual benchmark:** 1.2M packet enterprise capture (~142 MiB) with 12 chunks / 8 workers; measured 199.45 s in the v0.2.0 checked-in run (`docs/BENCHMARKS_1M.json`, 10/10 verified; ~2–11 min range depending on load); 20k/320k runs in `docs/BENCHMARKS.json`. Total suite: 100 tests.
- **v0.2.0 hardening (`tests/test_practitioner_fixes.py` + `test_hardening.py`):** sanitized subprocess env, redirect refusal, literal-key/plain-HTTP rejection, `local_only` default, HMAC-keyed ledger/anchors, `report-data.json` anchor, SARIF/JUnit, batch/compare, engagement metadata, asymmetric-capture preflight, Lead citation-preservation.

## 11. Deferred / future work

- DuckDB/SQLite packet index for sub-second repeated drilldown on multi-GB captures.
- Session-aware lossless parallel splitter (partition complete TCP streams, reconcile packet counts, re-run boundary streams) to answer the "split by session, not size" objection.
- Multi-capture synthesis: hundreds of pcaps → one reconciled joint report (batch/compare exist; joint multi-vantage inference does not).
- External human audit, public labeled real-capture corpus, and a 5–10 GB benchmark.
- Client-deliverable report mode: engagement/scope/branding fields and UTC now exist; timeline charts and plain-language bottom line do not.
- VoIP/SIP/RTP and routing (BGP/OSPF/VRRP/STP) deterministic packs.
- Enterprise IAM/audit/KMS/WORM profile (SSO/RBAC, external audit log, retention/legal hold).
- Always-on `watch` service and process-attribution ingest (ptcpdump/Stratoshark/ss/netstat).
- Always-on/triggered capture daemon with ring-buffer retention and failure-moment recall.
- Typed `Decode As` tool argument for non-standard ports (e.g. `-d tcp.port==8080,http`).
- Per-protocol field allowlist and format-aware value redaction (durable replacement for the current denylist).
- Standalone local desktop UI; Wireshark GUI handoff button.
- OpenAI Sign in with ChatGPT (eligible open-source/local apps) and official CLI backends after terms review.
- QUIC/HTTP3 decryption, VoIP/RTP, 802.11, OT/telecom deterministic packs.
- External independent benchmark and prompt-injection corpus.
- Sandboxed container runner for hostile captures.
