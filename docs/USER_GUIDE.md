# SharkSleuth User Guide

This guide walks a network engineer from installation to a frame-cited investigation report, including LLM providers, MCP integration, live/remote capture, and troubleshooting.

---

## 1. Install and verify

### 1.1 Wireshark CLI

SharkSleuth uses the official Wireshark CLI. Install a current release: **Wireshark 5.0.1** (recommended; 5.0.1/4.6.11 tested on Windows; 4.2.2 exercised in Linux Docker/CI).

| OS | Install | Typical `tshark` path |
|---|---|---|
| Windows | [Wireshark installer](https://www.wireshark.org/download.html) (includes Npcap 1.89) | `C:\Program Files\Wireshark\tshark.exe` |
| Debian/Ubuntu | `sudo apt install tshark` (also `wireshark-common`) | `/usr/bin/tshark` |
| Fedora/RHEL | `sudo dnf install wireshark-cli` | `/usr/bin/tshark` |
| macOS | `brew install --cask wireshark-app` (includes ChmodBPF) or official DMG | `/Applications/Wireshark.app/Contents/MacOS/tshark` |
| macOS (CLI only) | `brew install wireshark wireshark-chmodbpf` | `/opt/homebrew/bin/tshark` or `/usr/local/bin/tshark` |

**Live capture permissions** (needed only for `sharksleuth capture`; offline `analyze`/`ask`/`filter` work without them):

- **Windows:** Npcap service must be running. Default install (`/admin_only=no`) lets standard users capture; `/admin_only=yes` raises UAC per capture and breaks unattended use. Check with `sc query npcap` and `dumpcap -D`.
- **Linux:** only `dumpcap` needs privileges. On Debian/Ubuntu run `sudo dpkg-reconfigure wireshark-common` (answer Yes), then `sudo usermod -aG wireshark "$USER"` and start a new login session. Verify with `id -nG`, `getcap /usr/bin/dumpcap`, and `dumpcap -D`. Do not fix permissions with `sudo tshark` or setuid `tshark`.
- **macOS:** install `ChmodBPF` (included in the app/DMG). It grants `/dev/bpf*` to the `access_bpf` group.

### 1.2 SharkSleuth

```bash
python -m pip install -e .
sharksleuth --version
sharksleuth doctor
```

`doctor` checks Python, TShark version/features, `capinfos`/`editcap`/`dumpcap`, `dftest` (optional), interface enumeration, config, whether provider API-key environment variables are set, and (for local Ollama/LM Studio profiles) whether the configured local endpoint is actually listening. Fix any `FAIL`; `WARN` items are usually optional (an unreachable local model server is a warning with a start-the-server or `--offline` hint).

If TShark is not found:

```bash
sharksleuth doctor --tshark "C:/Program Files/Wireshark/tshark.exe"
# or set it for the session:
# PowerShell:  $env:SHARKSLEUTH_TSHARK = "C:\Program Files\Wireshark\tshark.exe"
# bash/zsh:    export SHARKSLEUTH_TSHARK=/usr/bin/tshark
```

You can also pass `--tshark` to any command.

---

## 2. First investigation (no AI key required)

```bash
sharksleuth analyze examples/slow_http.pcap
```

What happens:

1. `capinfos` records the manifest (SHA-256, packets, duration, snaplen, time order).
2. One TShark pass collects the full-file census (`io,phs`, `expert`, `conv,tcp`, `conv,udp`, `endpoints,ip`, `io,stat,1`, `dns,tree`, `dhcp,stat`, `http,tree`) **and** selective anomaly rows.
3. Deterministic detectors turn the rows into candidate findings:
   - TCP zero window / retransmissions / resets (with same-stream correlation),
   - DNS errors, slow responses, retransmissions, long query names,
   - TLS alerts and visibility gaps,
   - DHCP NAK / incomplete DORA transactions,
   - ARP duplicate-IP conflicts,
   - HTTP errors, slow responses (with the `http.time` reassembly caveat), cleartext Authorization presence,
   - possible TCP SYN fan-out / port scan.
4. The deterministic validator checks the hash-chained query ledger and verifies every cited frame is present in the cited query rows.
5. Reports are written to `./sharksleuth-cases/<capture>-<timestamp>/report/`.

Useful flags:

| Flag | Meaning |
|---|---|
| `--case-dir DIR` | Choose the workspace directory. A non-empty directory is refused unless `--resume` is used for the same capture and an intact ledger. |
| `--keylog FILE` | Decrypt TLS with a keylog into a local working copy (sensitive). Missing/malformed keylogs fail before a case directory is created. |
| `--question "..."` | Put the question on the report. |
| `--no-parallel` | Disable automatic chunking on captures ≥300k packets. |
| `--chunk-size N` / `--workers N` | Tune large-capture chunking (5,000–500,000 packets / 1–12 workers; defaults 100,000 / 8). |
| `--max-rows N` | Cap for per-detector rows (1–5000; default 200). |
| `--timeout SECONDS` | Positive per-query timeout (default 300). |
| `--reverify` | Re-execute cited field queries during validation (slower, stronger). |
| `--json` | Print a machine-readable JSON summary (`case_id`, `reports`, `report`). |

Global `--tshark` and `--config` options work before or after the subcommand, e.g. `sharksleuth --tshark /path/to/tshark analyze capture.pcap`.

### Reading the report

Open `report/report.html` in a browser for the best experience, or `report/report.md` in any Markdown viewer. The HTML report puts the at-a-glance tiles, a table of contents, and **Findings** first so results are above the fold. The Markdown report starts with a Contents list, Executive summary, Capture facts, then Findings (all linked from the Contents list). Both formats contain:

1. **Findings** — ordered by severity with sequential IDs (`F-001..`); each has status, confidence, category, frames, streams, query IDs, explanation, inline evidence rows (frame/endpoints/stream/field values), recommendation, and limitations.
2. **Executive summary** — the bottom line and verifier status.
3. **Capture facts** — file, SHA-256, packets, duration, format, snaplen, time order, decryption.
4. **Ruled out** — rejected candidates / alternatives tested, each with citations.
5. **Coverage & evidence ledger** — what ran, over which scope, status, and gaps. Standing caveats on a `complete` row are shown in the ledger but do not count as gaps.
6. **Next steps**.
7. **Open cited frames (Wireshark / TShark)** — exact commands, e.g.:
   ```bash
   wireshark -r "capture.pcap" -Y "frame.number == 21 || frame.number == 34 || frame.number == 36"
   ```
8. **Queries appendix** — every TShark query used, with exit code and timing.
9. **Limitations** and **How to read this report**.

**Status meanings:** `confirmed` = directly observed fact; `likely` = best-supported interpretation with stated alternatives; `unresolved` = needs more evidence; `verified` = passed deterministic validator (and Verifier in `ask` mode). Findings that fail validation/verification are **withheld** from the verified findings and listed in limitations. Console summaries disclose when frame/query lists are truncated (`(+N more; full list in report)`).

---

## 3. Ask the agent (LLM mode)

```bash
sharksleuth init
```

`init` writes example profiles (local Ollama/LM Studio, OpenAI, OpenRouter, Anthropic) and **no default profile and no mock profile**. Without `--profile` (or `SHARKSLEUTH_PROFILE`), `ask` runs offline deterministic mode instead of trying to reach a local server that may not be running. Pass `--require-llm` to make an unset/unknown profile an error instead of an offline fallback; an unknown `SHARKSLEUTH_PROFILE` or `default_profile` also fails closed (exit 2). A bad `--profile` fails before any case directory is created. Edit `~/.sharksleuth/config.toml` (or pass `--config ./sharksleuth.toml`; auto-loading a project-local config requires `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`), then:

```bash
# local Ollama (no cloud egress)
ollama pull qwen3:8b        # use a model that supports tool calling
sharksleuth ask examples/slow_http.pcap "Why is the app slow?" --profile ollama_local

# OpenAI-compatible API
export OPENAI_API_KEY=...    # or OPENROUTER_API_KEY / ANTHROPIC_API_KEY
sharksleuth ask examples/slow_http.pcap "Why is the app slow?" --profile openai
```

The agent loop:

1. **Deterministic triage** runs first (same as `analyze`).
2. **Lead Analyst** receives the question, compact overview, candidate findings, and skill metadata. It calls typed tools (`tcp_health`, `query_packets`, `tls_check`, ...) and loads skills (`load_skill`) as needed.
3. **Deterministic validator** re-runs cited field queries (unless `--no-reverify`) and checks frames/streams against the rows.
4. **second-pass LLM Verifier** receives the findings, coverage, and evidence in a fresh context. It may call read-only tools and returns an overall verdict plus `passed`/`rejected`/`unresolved` per finding. If the Verifier returns invalid JSON, rejects overall, leaves any finding unresolved, or its provider errors, **all findings are withheld** (fail closed).
5. Findings not verified by both gates are withheld; the report shows why. Lead Analyst answer and next steps are also withheld unless verification passes; links/control characters in LLM-authored report prose are neutralized. Ruled-out items must cite a real logged query.
6. With `--json`, provider configuration/runtime failures still print a JSON envelope with `error`, `case_id`, `reports`, and deterministic `report` (exit code 1). Handled CLI errors print `{"ok": false, "error": "...", "exit_code": 2}` on stdout (plus stderr). `--fail-on {low,medium,high,critical}` exits **3** when a verified finding meets/exceeds that severity and adds a `gate` object to the JSON.

Flags: `--offline` (no LLM), `--require-llm`, `--fail-on`, `--no-verify` (skip Verifier; report says so), `--no-reverify`, `--max-steps` (≥1), `--max-tool-calls` (≥0), `--profile`, `--model`, `--base-url`, `--provider`, `--protocol`, `--json`.

### Provider profiles

Each profile is a TOML table. Secrets are read from the named environment variable; never store keys in config.

```toml
[profiles.openai]
provider = "openai"            # uses Responses API
protocol = "responses"
base_url = "https://api.openai.com/v1"
api_key_env = "OPENAI_API_KEY"
model = "gpt-5"                # pin an org-available model
max_tokens = 4096
temperature = 0
privacy = "internal"

[profiles.openrouter]
provider = "openai_compatible"
protocol = "chat_completions"
base_url = "https://openrouter.ai/api/v1"
api_key_env = "OPENROUTER_API_KEY"
model = "openai/gpt-5"         # replace with a tool-capable slug
privacy = "internal"

[profiles.anthropic]
provider = "anthropic"
protocol = "anthropic_messages"
base_url = "https://api.anthropic.com/v1"
api_key_env = "ANTHROPIC_API_KEY"
model = "claude-sonnet-4-5"    # pin an available model
max_tokens = 4096
privacy = "internal"

[profiles.ollama_local]
provider = "ollama"
mode = "local"
protocol = "chat_completions"
base_url = "http://127.0.0.1:11434/v1"
model = "qwen3:8b"
privacy = "local_only"
```

`privacy.data_class = "confidential"` or `"local_only"` blocks cloud profiles unless you explicitly override. Local models must support tool calling; verify with a small capture before relying on them.

### Subscriptions vs API keys

- **ChatGPT Plus / Claude Pro** do not include general API access. Use the **MCP server inside the official AI client** (next section), so the client handles your subscription login.
- **Standalone `ask`** needs an API key or a local model.
- Never paste browser cookies/session tokens, and do not read `~/.codex/auth.json` or `~/.claude` credentials. SharkSleuth does not support those flows.

---

## 4. MCP integration (Claude Code, Codex CLI, Cursor, LM Studio)

The MCP server exposes 18 tools: `open_capture`, `case_report`, and the 16 typed tools (`capture_overview`, `conversation_list`, `tcp_health`, `dns_summary`, `tls_check`, `dhcp_arp_check`, `http_check`, `query_packets`, `frame_inspect`, `follow_stream`, `validate_filter`, `find_fields`, `coverage_status`, `run_triage`, `environment_probe`, `load_skill`). Skills are also available as `shark://skills/<name>` resources.

Start the server (stdio):

```bash
sharksleuth mcp --allow-dir "C:/captures"
```

- `--allow-dir` is **required**, repeatable, and each directory **must already exist** (the server fails closed otherwise). `open_capture` rejects any path outside these directories.
- `open_capture` preflights the file before hashing/analysis: it must be a classic pcap or pcapng (magic-byte check) and no larger than `--max-capture-mb` (default 2048 MiB). Non-capture files are rejected immediately; use the CLI `analyze` for larger captures or raise the limit.
- `--case-root` chooses where MCP cases are created (default `./sharksleuth-cases`); case IDs include a timestamp and random suffix.
- The server is read-only: no raw tshark/shell, no live capture, no object export, no keylog path from the model.
- `case_report` renders Markdown/HTML/JSON from validated deterministic findings. The server does not run the LLM Verifier; reports state this.
- Notifications never receive responses; unsupported protocol versions negotiate to a supported version; unknown skill URIs return JSON-RPC `-32602`; stdio is UTF-8 (non-ASCII capture paths work under default Windows encoding).
- If the host cannot find `sharksleuth` on `PATH`, use its absolute path or `python -m sharksleuth mcp --allow-dir ...` in the client config.

**Claude Code:**

```bash
claude mcp add --transport stdio sharksleuth -- sharksleuth mcp -- --allow-dir "C:/captures"
```

(The extra `--` is accepted by SharkSleuth and prevents the host CLI from consuming `--allow-dir`.)

**Codex CLI** (`~/.codex/config.toml`):

```toml
[mcp_servers.sharksleuth]
command = "sharksleuth"
args = ["mcp", "--allow-dir", "C:/captures"]
```

**Cursor / VS Code / LM Studio (generic JSON):**

```json
{
  "mcpServers": {
    "sharksleuth": {
      "command": "sharksleuth",
      "args": ["mcp", "--allow-dir", "C:/captures"]
    }
  }
}
```

- **Cursor:** add the JSON above to `~/.cursor/mcp.json` (or `.cursor/mcp.json` in the project).
- **VS Code:** add it under `mcp.servers` in user/workspace settings or `.vscode/mcp.json` depending on your VS Code version.
- **LM Studio:** open the app's MCP settings (`mcp.json` in LM Studio's config/program-data folder or via the UI's "Edit mcp.json") and add the JSON above. When using LM Studio as a *model provider* for standalone `ask`, use the `lmstudio_local` profile and pick a model that supports tool calling; when using LM Studio as the *MCP host*, LM Studio's loaded model must also support tool calling for it to invoke SharkSleuth tools.
- If the client cannot resolve `sharksleuth` on `PATH`, use the absolute executable path or `command = "python"`, `args = ["-m", "sharksleuth", "mcp", "--allow-dir", "..."]`.

**Suggested chat flow:**

> 1. `open_capture` with `C:/captures/demo.pcap`
> 2. `capture_overview`
> 3. Load `shark://skills/slow-app-triage` or call `load_skill`
> 4. Use `tcp_health`, `query_packets`, `frame_inspect` to gather frame evidence
> 5. Call `case_report` when done

**Skills installation** (for clients that read local skill folders):

```bash
sharksleuth skills install .claude/skills
sharksleuth skills list
sharksleuth skills show slow-app-triage
```

---

## 5. Filters from plain English

```bash
sharksleuth filter "DNS NXDOMAIN for example.com" --capture examples/slow_http.pcap
sharksleuth filter "TCP zero window" --capture examples/slow_http.pcap --json
sharksleuth filter "TLS handshake failures" --capture examples/tls.pcap
```

The rule-based builder handles common requests without an LLM and **preserves scope**: DNS rcodes/slow queries with the requested threshold (`DNS slower than 2 seconds` → `dns.time > 2`), DNS problems (`rcode != 0`), long DNS/TXT names (`len(dns.qry.name) > 40`), TLD/suffix queries (`DNS queries to .ru` → `dns.qry.name contains ".ru"`), HTTP errors/slow/auth and plural/class status codes (`HTTP 500s`, `HTTP 404`, `HTTP 500 or 503`, `HTTP 5xx`), TLS alerts/SNI (including `TLS unknown CA` → `tls.alert_message.desc == 48`, `TLS handshake failures` → `tls.alert_message.desc == 40`, `TLS problem` → non-benign alerts), TCP zero-window/retrans/dup-ACK/reset/stream scope (`retransmissions for stream 0`), TCP handshake problems (SYN/RST with caveat), SYN scan, DHCP message types/problems (NAK/Decline), ARP duplicate, directional (`from A to B`) and bidirectional (`between A and B`) host pairs, IP/port/protocol filters, and a generic `why is this slow` slow-indicator filter. With `--profile`, an LLM drafts the filter, but it is still validated (`dftest` or TShark) and tested against the capture before being returned.

- **Raw display filters pass through:** `sharksleuth filter "tcp.port == 443"` validates the expression and returns it unchanged (`source: provided`). Invalid raw filters fail with the TShark message.
- **Fail closed:** requests naming a scope the rule set cannot represent (e.g. `BGP flaps`, `show failed SMB logins`) return an error with examples instead of a broader filter that looks successful.
- **Cheat sheet:** `sharksleuth filter --examples` prints supported requests.
- Display commands use double-quote quoting so they can be pasted into Windows shells.

**Remember:** this is a **display filter** (`-Y`), not a capture/BPF filter (`-f`). A valid filter that matches zero frames is **not** proof that the traffic never happened; SharkSleuth prints that warning whenever `matched == 0`.

---

## 6. TLS checks and decryption

```bash
sharksleuth tls check examples/tls.pcap
sharksleuth tls check examples/tls.pcap --keylog keys.log
sharksleuth analyze examples/tls.pcap --keylog keys.log
```

`tls check` reports:

- TLS frames, ClientHello count, SNIs, QUIC frame count;
- **visible non-benign TLS alerts** (routine `close_notify`/`user_canceled` excluded), joined to ClientHello SNI and direction (`client_to_server`/`server_to_client`);
- keylog entries and labels (no secret values), matched Client Randoms vs. sampled ClientHellos;
- plaintext HTTP/1.x/2/3 frames decoded with the keylog;
- a status: `keylog_required`, `handshake_missing`, `not_decryptable`, `keys_match_but_no_http`, `decryptable`, `no_tls`, `quic_only`, and plain reasons;
- **NEXT STEPS** (also in JSON as `next_steps`): for `keylog_required`, how to obtain a keylog (`SSLKEYLOGFILE`), the exact `--keylog` command to re-run, and the requirement that the capture includes the ClientHello; for `not_decryptable`/`handshake_missing`/`quic_only`, the specific next action.

**Getting a keylog:** set `SSLKEYLOGFILE` before launching the client (`$env:SSLKEYLOGFILE="$PWD\keys.log"` in PowerShell, then start the client from that shell), reproduce the connection, stop the client, then run `sharksleuth tls check capture.pcap --keylog keys.log`. OpenSSL-based tools such as `curl` and many browsers honor it; some apps ignore it. Capture from before the TCP/TLS handshake. TLS 1.3 encrypts most alerts; QUIC/HTTP3 decryption is not supported.

Exit codes: `0` for `decryptable`, `keys_match_but_no_http`, `keylog_required`, `no_tls`; `1` for `not_decryptable`, `handshake_missing`, `quic_only`; `2` for configuration/input errors; `3` when `--fail-on-alerts` is passed and visible non-benign alerts are present. Without `--case-dir`, `tls check` uses a temporary case directory and removes it afterward; pass `--case-dir` only if you want to keep the TLS readiness ledger. Missing, empty, or malformed keylogs fail cleanly before a case directory is created.

`--keylog` on `analyze`/`ask` creates a decrypted working copy under the case's `working/` directory using `editcap --inject-secrets tls,...`. After injection, SharkSleuth verifies the keylog against sampled ClientHello randoms and counts plaintext HTTP decoded from the working copy; TLS coverage is only `complete` (and `tls_check.decryptable_now` only true) when that verification succeeds. Unrelated cleartext HTTP elsewhere in the capture is never counted as decrypted TLS. The original capture is never modified. The working copy contains secrets: keep it local, do not share it, and delete it when done. Keylog paths are redacted (`<KEYLOG>`) from every query-ledger record and are never exposed to the LLM/tool layer.

TLS 1.3 encrypts many alerts/handshake details; absence of visible alerts is not proof of health. QUIC/HTTP3 payload decryption is not implemented in this release.

---

## 7. Live and remote capture (bounded)

```bash
# See the plan only
sharksleuth capture --interface eth0 --filter "tcp port 443" --duration 60 --max-packets 200000 --out caps/web.pcapng --dry-run

# Execute (explicit --yes required)
sharksleuth capture --interface eth0 --filter "tcp port 443" --duration 60 --max-packets 200000 --out caps/web.pcapng --yes

# Ring buffer (local): 5 files x 100 MB, stop after 10 minutes
sharksleuth capture --interface 3 --out caps/ring.pcapng --duration 600 --ring-files 5 --ring-size-mb 100 --yes

# Remote via key-only SSH (streams dumpcap from sensor, excludes SSH traffic)
sharksleuth capture --remote sensor@example.net --interface eth0 --filter "host 10.0.0.5" --duration 60 --out caps/remote.pcapng --dry-run
```

Safety limits: duration 1–3600 s (default 30), max packets up to 5,000,000, ring files 1–50, ring size 1–1024 MB, snaplen 64–262144. Output is never overwritten. Shell-unsafe characters and obviously malformed BPF filters (unbalanced parentheses, trailing boolean operators, missing values, typos like `tcp por 80`) are rejected. Dry-run prints `ring=disabled` when no ring buffer is configured and uses double-quote display for local paths/arguments; the remote SSH command keeps POSIX quoting for the remote shell. Remote capture uses `ssh -o BatchMode=yes` and excludes `tcp port 22`; password auth is not used. The agent/MCP surface never exposes live capture.

---

## 8. Large captures (≥300k packets)

Automatic parallel mode splits the capture into packet-count chunks, analyzes chunks concurrently, and merges findings back to **original frame numbers**. Classic pcap uses a fast stdlib splitter; pcapng uses `editcap` range selection. Chunks are removed after analysis unless `--keep-chunks`. If `--chunk-size` is larger than the capture (one chunk), SharkSleuth falls back to single-pass mode and cleans up temporary chunks.

```bash
sharksleuth analyze big.pcapng --workers 8 --chunk-size 100000
sharksleuth analyze big.pcapng --no-parallel          # force single-pass
```

How boundaries work:

- Each chunk includes **overlap context** of `min(2000, max(200, chunk/10))` packets on each side (capped at `chunk/4`). For a 100,000-packet chunk this is ±2,000 packets around every boundary.
- Census taps (`-z io,phs`, `expert`, conversations, endpoints, I/O, DNS, DHCP, HTTP) are scoped to each chunk's **primary** frame range, so merged census totals are exact and do **not** double-count overlap frames. Anomaly rows cover the whole chunk (primary + overlap context).
- Detector events are anchored to one **primary** chunk; overlap rows are context only (e.g. a DNS request just before a boundary, a DHCP Discover before the boundary, or TCP state just after it). A slow DNS response, retry-delayed DNS response, slow HTTP response, or DHCP NAK straddling a boundary is detected once, not duplicated or misreported as incomplete. SYN fan-out uses a bounded whole-chunk SYN-only query whose row cap scales with chunk size (5,000–50,000 rows) and anchors the finding to the primary owner of the first probe, so scans straddling a boundary are still caught; if the query still truncates on extremely SYN-dense chunks, the coverage row is `partial` with the exact cap.
- Findings of the same class are merged across chunks: counts are summed, frames/query IDs are unioned, titles and explanations are regenerated from merged fields, and the frame list is capped at 24 representative frames (disclosed in limitations and fields). Chunk-negative ruled-out entries (e.g. "No DNS anomalies") are dropped when another chunk found that class.
- A flow whose request/state is more than `2 × overlap` packets before its response across a boundary can still be missed; use `--no-parallel` when strict whole-file state is required for a particular capture.

Disclosures in large mode:

- TCP stream IDs are chunk-local and **omitted everywhere** (findings, prose, fields, and query rows are stripped/renamed); frame numbers and frame-number fields (`alert_details`, `samples`, `nak_frames`, etc.) are translated to original numbers.
- `frame.time_relative` resets per chunk; parent query rows store it as `chunk_local_time_relative` and use `frame.time_epoch` for absolute time.
- If any chunk fails, coverage shows `failed` and the affected frames are disclosed as not analyzed. If the classic-pcap splitter finds a truncated final record, a `Large-capture split integrity` row is `partial` with the trailing byte count and a gap.
- Per-chunk primary-scoped census results are merged (exact sums for frames/bytes/protocol totals; conversation durations are maxima; I/O peak list is per-chunk; total frames work for Ethernet and non-Ethernet link types).
- Coverage rows aggregate results/gaps across chunks: up to 12 distinct chunk result/gap strings are shown per check, and any overflow is explicitly counted (`(+N more chunk result variant(s) not shown)`) instead of silently dropped; the parallel row discloses overlap and its limit.
- `analyze --reverify` (on large captures) and `verify` re-execute chunk-scoped parent queries against the original capture (combined anomaly queries restricted to each chunk's original frame range; targeted filters with frame numbers translated). Queries whose filter depends on chunk-local `tcp.stream` are explicitly skipped and disclosed in the validator summary and coverage (`partial`).

To tune for your machine: more workers/chunks helps on fast disks/CPUs; fewer workers may reduce contention on slow disks. Overlap context adds a small amount of work per chunk. Very large chunk sizes (e.g. 200,000 packets) reduce scheduling overhead but increase per-chunk memory and SYN-query caps; on SYN-dense traffic prefer the default 100,000-packet chunks unless you have spare RAM. Peak memory scales mainly with concurrent workers (~150–250 MB per TShark census worker plus merge overhead); on an 8 GB workstation, 8 workers is comfortable and 12 workers is close to the limit. In our tests, a 1.2M-packet capture took roughly 2–11 minutes depending on disk, CPU contention, and background load; plan for a wide range on shared workstations. Throughput on large captures is roughly 3,400–3,800 packets/s on an idle machine (a 320k capture took ~106 s under load), but a **20k capture still takes ~25–41 s** because of four fixed TShark passes; a real 5 GB capture has not been benchmarked and would likely take hours. Explicit `--chunk-size`/`--workers` values on captures below 300k packets print a warning because single-pass mode is used.

---

## 9. Saved cases

```
sharksleuth-cases/<name>-<timestamp>/
  manifest.json          # capture hash, tool versions, mode, provider, verifier status, large-capture metadata
  queries.jsonl          # append-only hash-chained query ledger (argv, counts, evidence rows, chain_hash)
  coverage.json          # coverage ledger
  findings.json          # all findings (verified flag + validator/verifier notes)
  artifacts/
    census.json          # parsed census (no bulk rows)
    census-stats.txt     # raw TShark tap output
    anomaly-meta.json    # combined anomaly query metadata
    ruled_out.json
    report-data.json     # exact data passed to the renderer
    agent-trace.json     # Lead/Verifier tool calls, timings, usage (no packet payloads)
  report/report.md|html|json
  working/               # decrypted working copy / large-capture temp (deleted after merge)
```

Commands:

```bash
sharksleuth report --case-dir sharksleuth-cases/demo-20261219-...   # offline: no capture/TShark needed
sharksleuth verify --case-dir sharksleuth-cases/demo-20261219-...   # re-run deterministic validation
```

`report` reads only the manifest and saved artifacts, rebuilds Markdown/HTML/JSON from the current `findings.json`/`coverage.json`, and works even after the original capture is deleted or TShark is unavailable. **Artifact anchors:** after analysis/verify, the manifest stores SHA-256 hashes of `findings.json` and `coverage.json`. `report` fails closed (exit 2) if either file was edited after analysis; pass `--allow-modified` to render anyway, in which case the report discloses "Artifact integrity check failed". It also re-checks the saved query ledger chain/anchor offline and adds a limitation if the ledger was tampered with, truncated, or its manifest anchor is missing/malformed. To regenerate reports after a legitimate manual edit, prefer `verify` (which re-anchors) or use `--allow-modified` knowingly.

`verify` checks artifact anchors first and fails closed (exit 1, JSON summary with `artifact_anchors_ok: false`) if `findings.json` or `coverage.json` does not match the manifest, before re-executing any queries. Otherwise it re-executes cited targeted field queries and compares rows. For findings that cite only the combined census+evidence query (no per-class filter metadata), it runs one fresh frame-number query against the working capture to confirm every cited frame still exists; the result is recorded under `frame_recheck` in the JSON output and logged as a `validator` query. `verify` is a **monotonic integrity gate**: it can withhold a previously verified finding, but it never promotes a previously withheld finding (`promotion_blocked`); re-run `ask` for second-pass LLM audit. It preserves the saved Verifier status and downgrades a stale `passed` status to `unresolved` if the verified finding set changed. On large-capture cases, chunk-scoped queries are re-executed against the original capture; chunk-local `tcp.stream` queries are skipped and disclosed. Expect `verify` to take longer than the original analysis on large captures (it re-runs evidence queries); on the 1.2M-packet benchmark this took roughly 22 minutes because each chunk-scoped query re-reads the original capture. Tampered/truncated/corrupt ledgers are opened by `verify` specifically so it can report exit code 1 and write `failed` coverage; `--resume` still refuses them.

---

## 9b. Batch, compare, CI formats, and client metadata

```bash
# Analyze every capture in a folder; writes per-case reports + batch-summary.csv/.json
sharksleuth batch captures/ --out batch-out --recursive --fail-on high

# Compare a before/after capture or two saved cases (findings added/removed + metric deltas)
sharksleuth compare before.pcap after.pcap --fail-on-regression
sharksleuth compare sharksleuth-cases/before-... sharksleuth-cases/after-... --json

# CI formats + report header metadata
sharksleuth analyze change.pcap --fail-on high --sarif out.sarif --junit out.junit.xml \
  --client "Acme Corp" --engagement "CHG-2026-001" --analyst "A. Engineer" --scope "Before-change baseline"
```

- `batch` skips non-capture files, isolates per-file errors, exits 3 if any capture meets `--fail-on`, exits 1 if any capture failed. `batch-summary.csv` has name, case id, packets, findings, highest severity, coverage gaps, gate, and report paths.
- `compare` accepts two saved case directories or two captures (captures are analyzed into temp cases). It reports added/removed findings, severity changes, numeric metric deltas (`retransmission_frames`, `zero_window_frames`, `alerts_total`, `error_rows`, etc.), and a regression list. `--fail-on-regression` exits 3 on new/worsened findings or increased metrics.
- `--sarif` writes SARIF 2.1.0 (`runs[0].tool.driver.rules`, one result per verified finding, `level` mapped from severity). `--junit` writes JUnit XML with one testcase per finding; a finding is marked failed only when it meets `--fail-on`.
- `--client`, `--engagement`, `--analyst`, `--scope` appear in the Markdown/HTML report header and are preserved across offline `report` regeneration.

### Keyed evidence (`SHARKSLEUTH_SIGNING_KEY`)

Set `SHARKSLEUTH_SIGNING_KEY` (at least 16 random characters; store it outside the case directory) **before** creating a case to switch the query chain and artifact anchors from unkeyed SHA-256 to HMAC-SHA256. The manifest records `integrity.mode = "hmac-sha256"` and a `key_id` (not the key). `verify` and `report` then require the matching key; a missing/wrong key fails closed, and a key-holding verifier refuses a manifest flipped to `unkeyed` (downgrade). Set `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1` to require keyed evidence even without holding the key. Unkeyed cases remain accidental-edit detection only.

A project-local `./sharksleuth.toml` is not auto-loaded unless `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`; use `--config`, `SHARKSLEUTH_CONFIG`, or `~/.sharksleuth/config.toml`.

### Cloud egress defaults

`privacy.data_class` defaults to `local_only`, so remote/cloud profiles are refused unless the config explicitly sets `data_class = "internal"` or `"public"`. Remote endpoints must be `https://`; plain `http://` is allowed only for loopback/local runtimes. Literal `api_key` values in config profiles are rejected — use `api_key_env`.

---

## 10. Troubleshooting

| Symptom | Fix |
|---|---|
| `TShark was not found` | Pass `--tshark /path/to/tshark` or set `SHARKSLEUTH_TSHARK`; run `sharksleuth doctor`. |
| `dumpcap: Permission denied` (Linux) | Add user to `wireshark` group / set `cap_net_raw,cap_net_admin` on `dumpcap`, re-login; verify `getcap /usr/bin/dumpcap`. |
| No interfaces listed (Windows) | Install/start Npcap; check `sc query npcap`. |
| `tshark: You don't have permission to read the file ...` (Ubuntu 25.04+/26.04) | Ubuntu's AppArmor profile for `tshark` only allows reads under `/tmp`, `/var/tmp`, `~/tmp`. Copy the capture there, or add `owner @{HOME}/** rw,` to `/etc/apparmor.d/local/tshark` and run `sudo apparmor_parser -r /etc/apparmor.d/tshark`. |
| `"separator" is not a valid field output option` (PowerShell) | Quote `-E "separator=,"`; SharkSleuth itself uses argv arrays and is unaffected. |
| Provider returns 401/403 | Set the env var named by `api_key_env`; verify `sharksleuth doctor` shows it as set. |
| `Unknown profile` or `Missing API key` | Run `sharksleuth init`, edit a profile, pass `--profile <name>` (or use `--offline`). `init` sets no default profile. |
| Provider says model does not support tools | Choose a tool-capable model; test with `ask --offline` first, then the provider. |
| Verifier `unresolved` / all findings withheld | Model returned invalid JSON, did not check every finding, or failed; inspect `agent-trace.json`, retry with a stronger model, or review the withheld findings. This is fail-closed behavior. |
| TLS not decrypting | Run `tls check --keylog keys.log`; check handshake presence, visible alerts, Client Random match, split captures, TLS 1.3 keylog labels. `tls check` exits 1 for `not_decryptable`/`handshake_missing`/`quic_only`. |
| `verify` says `promotion_blocked` | The finding was previously withheld (e.g. Verifier rejected it). `verify` never re-promotes; re-run `ask` for fresh second-pass LLM audit. |
| `report` after moving/deleting capture | `report` is offline and does not need the capture; `verify` does (it re-executes queries). |
| Large capture very slow | Use default parallel mode; increase workers (up to 12) or reduce other disk load; `--no-parallel` is slower. |
| HTML report looks empty | Ensure findings passed validation/verification; check `limitations` and `coverage.json`. |

---

## 11. Current limitations

- Basic VoIP is implemented (SIP final failures excluding 401/407, SIP retransmissions, per-SSRC RTP gaps/duplicates/jitter for 8 kHz codecs, single-direction RTP caveat). Full VoIP/UC (SIP ladder, SDP↔RTP correlation, RTCP, SIP-TLS/SRTP readiness) is not. QUIC/HTTP3 payload decryption, routing protocols (BGP/OSPF/VRRP/STP), wireless 802.11, OT/telecom, and SOC detection packs are not implemented as deterministic detectors.
- Unanswered DNS queries without retransmission and SYN failures outside fan-out patterns are not separate detectors; their coverage rows are `not_run` with an explicit gap.
- Large-capture boundary overlap is bounded; state spanning more than twice the overlap across a chunk boundary may be missed. Use `--no-parallel` for strict whole-file state on a specific capture.
- Agent tools query the original capture; on multi-million-frame captures, interactive `ask` tool calls can be slow. Deterministic `analyze` uses parallel chunking.
- The agent/MCP tool surface does not yet expose a `Decode As` argument (e.g. `-d tcp.port==8080,http`). Traffic on non-standard ports may therefore lack expected protocol fields; use CLI Wireshark/TShark for those captures until a typed Decode As tool is added.
- The second-pass LLM Verifier requires an LLM provider; deterministic `analyze` reports validator-verified findings with verifier status `not_run`.
- For credential safety, the agent/MCP `follow_stream` tool supports only `ascii`/`utf-8` (raw/hex modes are disabled) and `frame_inspect(include_bytes=true)` is disabled; credential fields (HTTP/1.x headers, HTTP/2/3 header values/header blocks, URI query fields, raw payload/segment fields, FTP/SMTP request arguments, JSON/XML values, SIP auth, Telnet data) are blocked from `query_packets`, and query-string tokens/auth headers/FTP `PASS`/Redis `AUTH`/IMAP `LOGIN`/JSON & XML secret keys/member values/form secrets/secret-looking path segments are redacted from evidence rows (including `http.request.uri` and `_ws.col.info`), findings, and the query ledger before storage/return. Use CLI Wireshark/TShark directly when you intentionally need raw bytes.
- MCP host mode cannot verify the host's chat prose; only server-rendered reports carry deterministic validation.
- OpenAI Sign in with ChatGPT / subscription OAuth and unmodified CLI agent backends are intentionally not implemented yet (terms/policy and product scope).
- Live capture and remote capture are CLI-only and untested in this workspace without Npcap/remote hosts (argument plans and safety limits are unit-tested).
- The evidence ledger grows with anomaly density, not just finding count; on very dense captures (many TLS handshakes/retransmissions), `queries.jsonl` can reach hundreds of MB and increase merge memory.
- Analysis is single-capture only. Multi-capture/vantage correlation (client-side + server-side, clock skew, split-file TLS keylogs) is not implemented; merge with `mergecap` first if you need one file, accepting clock-skew and provenance loss.
- Small captures pay ~10–40 s of fixed TShark overhead (20k packets took ~23–41 s); measured large-capture throughput is ~2,600–3,800 packets/s depending on load, not a guarantee. A 5 GB capture has not been benchmarked.
- Detector coverage is about 11 classes (TCP, DNS, TLS, DHCP, ARP, HTTP, SYN fan-out, capture health, basic VoIP/SIP/RTP) with fixed thresholds; there are no BGP/OSPF/EIGRP/VRRP/STP, full VoIP/UC (SIP ladder/SDP↔RTP/RTCP/SIP-TLS), 802.11, QUIC decryption, or SOC detections (beaconing, IOC/threat intel, DNS-tunnel scoring, exfil, lateral movement, JA3/JA4).
- By default the query ledger and artifact anchors are unkeyed (accidental/naive edit detection only). Set `SHARKSLEUTH_SIGNING_KEY` before case creation for HMAC-SHA256 keyed integrity; `verify` then requires the matching key. `verify` appends validator records to the ledger.
- Reports include engagement/scope/client/analyst header fields and UTC timestamps, but are not full branded client deliverables: no PDF layout, timeline chart, or plain-language executive rewrite; the automatic bottom line is technical prose.
- `--resume` on a completed case re-runs analysis and appends records rather than no-op'ing.
- There is no external third-party benchmark or human audit yet; the expert, practitioner, and industry review records in `docs/EXPERT_REVIEWS.md`, `docs/PRACTITIONER_REVIEWS_2026-12.md`, and `docs/INDUSTRY_REVIEWS_2026-12.md` are from independent reviewer agents, not external auditors.
- Batch/compare cover bulk runs and before/after diffs, not joint multi-vantage inference. `report-data.json` is anchored, but an unkeyed manifest can still be rewritten by a local administrator; use `SHARKSLEUTH_SIGNING_KEY` and store the key outside the case.
- Capture-integrity preflight flags one-sided TCP flows and small snaplen; it does not inspect every truncated frame or prove the capture topology.
