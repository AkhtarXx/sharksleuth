# SharkSleuth

**Local-first, evidence-grounded pcap triage on top of tshark.**
Deterministic findings cite frames you can re-check (engine-structural capture facts such as an empty capture are explicit exceptions), every coverage gap is written down, and nothing leaves your machine by default.

[![CI](https://github.com/AkhtarXx/sharksleuth/actions/workflows/ci.yml/badge.svg)](https://github.com/AkhtarXx/sharksleuth/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)
[![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20deps-0-brightgreen.svg)](pyproject.toml)

> **Positioning:** Wireshark stays the analyzer. SharkSleuth adds a deterministic, frame-cited triage pass, an auditable evidence ledger, a CI-friendly report, and an optional second-pass LLM audit (with a typed MCP server for AI clients). It is **not** a Wireshark replacement, SOC/NDR platform, or forensic chain-of-custody system.

- **Sample reports:** [`docs/samples/`](docs/samples/) (slow HTTP, DHCP NAK, TLS alerts, security capture)
- **Practitioner & industry reviews (independent AI reviewer agents, not human auditors):** [`docs/PRACTITIONER_REVIEWS_2026-12.md`](docs/PRACTITIONER_REVIEWS_2026-12.md), [`docs/INDUSTRY_REVIEWS_2026-12.md`](docs/INDUSTRY_REVIEWS_2026-12.md)
- **Real-provider evaluation:** [`docs/REAL_LLM_EVAL.md`](docs/REAL_LLM_EVAL.md) · **Deployment validation:** [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)
- **Threat model:** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- **Benchmarks & limits:** [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
- **False-positive suite:** [`docs/FALSE_POSITIVE_SUITE.md`](docs/FALSE_POSITIVE_SUITE.md)

---

## Quick start

### 1. Install Wireshark (once)

SharkSleuth orchestrates the official Wireshark CLI (`tshark`, `capinfos`, `editcap`, `dumpcap`). Install a current Wireshark release: **5.0.1** is recommended; **5.0.1/4.6.11** are the tested versions on Windows, and **4.2.2** is exercised in the Linux Docker image/CI (older releases may lack some fields).

- **Windows:** install from [wireshark.org](https://www.wireshark.org/download.html) (Npcap is only needed for live capture).
- **Linux:** `sudo apt install tshark` (or `wireshark-cli`).
- **macOS:** install the Wireshark app or `brew install --cask wireshark`.

**Ubuntu 25.04+/26.04 note:** Ubuntu's AppArmor profile for `tshark` allows reading captures only under `/tmp`, `/var/tmp`, or `~/tmp`. Copy captures there, or add `owner @{HOME}/** rw,` to `/etc/apparmor.d/local/tshark` and reload the profile (`sudo apparmor_parser -r /etc/apparmor.d/tshark`). Docker/CI runs handle this automatically.

If `tshark` is not on `PATH`, pass `--tshark /path/to/tshark` or set `SHARKSLEUTH_TSHARK`:

```powershell
$env:SHARKSLEUTH_TSHARK = 'C:\Program Files\Wireshark\tshark.exe'   # PowerShell
# export SHARKSLEUTH_TSHARK=/usr/bin/tshark                         # bash/zsh
```

### 2. Install SharkSleuth

```bash
# from the GitHub Release wheel (PyPI publishing is prepared via Trusted Publishing but not yet live)
pip install https://github.com/AkhtarXx/sharksleuth/releases/download/v0.2.0/sharksleuth-0.2.0-py3-none-any.whl

# or from source (run from the repository root)
python -m pip install -e .
```

Requires **Python 3.11+**. Runtime dependencies: **zero** (Python standard library only).

### 3. Check and run

```bash
sharksleuth doctor
sharksleuth analyze examples/slow_http.pcap
```

You get a console summary, `report/report.md`, a self-contained printable `report.html`, `report.json`, plus the case ledger (`manifest.json`, `queries.jsonl`, `coverage.json`, `findings.json`, `artifacts/`).

```text
BOTTOM LINE
Deterministic analysis produced 3 finding(s) with validator-verified citations: ...
VERIFIED FINDINGS (3)
  [HIGH] F-001 TCP flows show both retransmissions and zero-window ...
  [MEDIUM] F-002 TCP retransmissions observed (1 frame(s))
  [MEDIUM] F-003 HTTP response time > 1 s (1 sampled)
COVERAGE: ... GAP — ... LIMITATIONS ...
```

---

## Command reference

| Command | What it does |
|---|---|
| `sharksleuth doctor` | Checks Python, TShark version/features, `capinfos`/`editcap`/`dumpcap`, interfaces, config, provider keys. |
| `sharksleuth analyze <pcap>` | Deterministic full-file triage + evidence-validated report. Options: `--keylog`, `--question`, `--case-dir`, `--no-parallel`, `--chunk-size`, `--workers`, `--max-rows`, `--timeout`, `--fail-on {none,low,medium,high,critical}`, `--sarif <path>`, `--junit <path>`, `--client`, `--engagement`, `--analyst`, `--scope`, `--json`. |
| `sharksleuth ask <pcap> "<question>"` | Lead Analyst + second-pass LLM Verifier. Options: `--profile`, `--offline`, `--require-llm`, `--fail-on`, `--no-verify`, `--json`. Without a profile it runs deterministic offline mode; `--require-llm` makes that an error. |
| `sharksleuth filter "<request>"` | Natural-language → validated display filter. Scope-preserving rules, raw display-filter passthrough, `--capture` match count, `--examples`, optional LLM drafting. Unmappable requests fail closed. |
| `sharksleuth tls check <pcap>` | TLS readiness: ClientHello/SNI, visible non-benign alerts with SNI/direction, keylog match, plaintext frames, plain reasons, and **next steps** (keylog/`SSLKEYLOGFILE`). `--fail-on-alerts` exits 3. |
| `sharksleuth batch <paths> --out <dir>` | Analyze many captures into per-case reports plus `batch-summary.csv` / `.json`. Supports `--recursive`, `--fail-on`, `--json`. |
| `sharksleuth compare <left> <right>` | Compare two saved cases or captures: added/removed findings, severity changes, metric deltas, regressions. `--fail-on-regression` exits 3. |
| `sharksleuth verify --case-dir <dir>` | Fail-closed re-validation: checks artifact anchors + ledger chain, re-executes cited queries, withholds failures, never promotes previously withheld findings. |
| `sharksleuth report --case-dir <dir>` | Regenerate Markdown/HTML/JSON offline (no capture/TShark needed). Fails closed on artifact mismatch; `--allow-modified` renders with disclosure. |
| `sharksleuth capture ...` | Bounded live capture via `dumpcap` or key-only SSH remote. Requires `--yes`; `--dry-run` prints the plan. CLI only, never exposed to the LLM/MCP. |
| `sharksleuth skills list\|show\|install` | Inspect or install the bundled 14-skill pack (`--json` supported). |
| `sharksleuth mcp --allow-dir <dir>` | Read-only MCP stdio server for Claude Code / Codex CLI / Cursor / LM Studio (18 typed tools + 14 skill resources). |

**Exit codes:** `0` success; `1` validation/integrity or provider failure; `2` usage/config/tool error; `3` `--fail-on` / `--fail-on-alerts` / `--fail-on-regression` gate; `130` interrupted. With `--json`, handled failures print `{"ok": false, "error": "...", "exit_code": N}` on stdout (plus stderr).

---

## What it detects

- **TCP:** retransmissions, fast retransmissions, zero-window (direction-aware, reopening frame/duration), RSTs (probe RSTs folded out), duplicate ACKs, capture gaps (`Previous segment not captured`), SYN fan-out / port scan.
- **DNS:** NXDOMAIN/SERVFAIL/REFUSED, slow responses (retry-delayed responses excluded), retransmissions, unusually long query names.
- **TLS:** visible non-benign alerts joined to SNI and direction; readiness/decryption verification with keylog; TLS 1.3 alert caveats.
- **DHCP / ARP:** NAK (offered vs requested IP), incomplete DORA, duplicate-IP conflicts (both MACs + claim frames).
- **HTTP:** error responses, slow responses with TTFB vs total time, zero-window/retransmission linkage, cleartext Authorization presence (value never shown).
- **VoIP (basic):** SIP final failure responses (401/407 auth challenges excluded), SIP retransmissions, per-SSRC RTP sequence gaps/duplicates and RFC 3550-style jitter for 8 kHz codecs, single-direction RTP (possible one-way audio or one-sided capture, with caveats). SIP-TLS/SRTP payloads need keylog/endpoint capture; RTCP/SIP ladder correlation is roadmap.
- **Capture integrity:** asymmetric one-sided TCP flows, small snaplen, out-of-order timestamps, empty capture.
- **Not yet covered:** BGP/OSPF/VRRP/STP, full VoIP/UC (SIP ladder, SDP↔RTP correlation, RTCP, SIP-TLS/SRTP), 802.11, QUIC decryption, SOC detections (beaconing/IOC/exfil/JA3). See [Limitations](#honest-limitations).

---

## Large captures (and honest performance)

Captures with **≥300,000 packets** are automatically split into packet-count chunks (default 100k) with boundary overlap, analyzed in parallel (default 8 workers), and merged back to original frame numbers. Census totals are exact; stream IDs are omitted in large mode and disclosed.

| Capture | Result |
|---|---|
| 20k packets | 23–41 s (fixed TShark passes dominate; ~480–860 pkt/s effective) |
| 320k packets | 106–123 s under load (~2,600–3,000 pkt/s) |
| 1.2M packets / 142 MiB | **199.45 s** in the v0.2.0 checked-in run (10/10 verified, `docs/BENCHMARKS_1M.json`); 195.65 s best earlier run; ~2–11 min range depending on load |
| Real 5 GB capture | **Not benchmarked**; likely hours. `--no-parallel` is the strict whole-file-state option |
| `verify` on 1.2M | ~22 min (re-executes cited chunk queries serially) |

**Known structural limit:** chunking is by packet count with bounded overlap (±2,000 packets), not by complete TCP session. State spanning more than `2 × overlap` across a boundary can be missed. A session-aware lossless splitter is the top roadmap item. See [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) for the reproducible benchmark script and machine details.

---

## Security, privacy, and evidence integrity

- **Local-first by default:** `privacy.data_class = "local_only"` unless you explicitly opt a capture class into cloud processing. Remote providers must use HTTPS; HTTP redirects are refused so auth headers are never forwarded.
- **No secrets in child processes:** Wireshark tools receive a sanitized environment (no `*_API_KEY`, `*_TOKEN`, signing keys, or `SSLKEYLOGFILE`).
- **Typed tools only:** no raw shell/`tshark` passthrough, no raw bytes (`follow_stream` ascii/utf-8 only, `frame_inspect(include_bytes=true)` disabled). Credential/payload fields are blocked, including HTTP auth/cookies, URI query strings, raw payloads, FTP/SMTP arguments, JSON/XML values, SIP auth, Telnet data, `urlencoded-form.*`, `mime_multipart.*`; evidence rows are redacted before ledger/model/report use. This is a denylist — defense-in-depth, not a guarantee.
- **Evidence ledger:** hash-chained `queries.jsonl` + manifest anchors for `findings.json`, `coverage.json`, and `artifacts/report-data.json`. Set `SHARKSLEUTH_SIGNING_KEY` before case creation to make the chain and anchors **HMAC-SHA256 keyed**; `verify` then requires the matching key and refuses an unkeyed manifest (downgrade). `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1` enforces keyed evidence without holding the key. Without a key or that policy flag, unkeyed anchors detect accidental/naive edits, not a local admin who rewrites the manifest.
- **Config trust:** project-local `./sharksleuth.toml` is not auto-loaded from the current directory unless `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`; use `--config`, `SHARKSLEUTH_CONFIG`, or `~/.sharksleuth/config.toml`.
- **LLM trust boundary:** packet text is fenced as untrusted; a fresh-context second-pass LLM Verifier audits every finding; malformed, ambiguous, duplicate, or echoed-schema-plus-contradicting-prose output fails closed. In MCP host mode the server does not run the LLM Verifier; server reports state this.
- **Not claimed:** court-admissible chain of custody, tamper-proofing, root-cause verdicts, SOC/NDR coverage, or zero false positives. See [`SECURITY.md`](SECURITY.md) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## TLS decryption: getting a keylog

`sharksleuth tls check capture.pcap` tells you whether the handshake is present, which SNIs/alerts are visible, and whether a keylog matches. To produce one:

1. Set `SSLKEYLOGFILE` **before launching the client** (`$env:SSLKEYLOGFILE="$PWD\keys.log"` in PowerShell, then start the client from that shell). OpenSSL-based tools such as `curl` and many browsers honor it; some apps ignore it.
2. Reproduce the connection, then stop the client.
3. Run `sharksleuth tls check capture.pcap --keylog keys.log` (or `analyze ... --keylog keys.log`).

The capture must include the ClientHello from the same session. TLS 1.3 encrypts most alerts; QUIC/HTTP3 decryption is not implemented. Keylog paths are redacted from artifacts; the decrypted working copy stays in the local case (never share it).

---

## AI modes: standalone `ask` vs MCP

- **Standalone `ask`** uses an API key or local model (`ollama_local`, `lmstudio_local`, OpenAI-compatible, Anthropic). A subscription is **not** an API key. Without a profile it runs deterministic offline mode.
- **MCP host mode** lets Claude Code / Codex CLI / Cursor / LM Studio use their own login: `sharksleuth mcp --allow-dir "C:/captures"`. The server is read-only, stdio-only, allowlisted, and exposes no live capture/keylog/shell tools. Server-rendered reports carry deterministic validation; host chat prose is not verified by the server.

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

**Real-provider evidence:** two self-reported production Cloudflare Workers AI runs (GLM-5.3 on slow_http, DeepSeek V4.1 Flash on security) are documented in [`docs/REAL_LLM_EVAL.md`](docs/REAL_LLM_EVAL.md) with summary JSON; the test suite uses a real local HTTP OpenAI-compatible server plus a scripted mock. This is not a broad model benchmark.

---

## Honest limitations

- Single capture only (no multi-vantage/cross-file correlation yet); `batch` and `compare` cover bulk runs and before/after diffs, not joint inference.
- Packet-count chunking with bounded overlap, not session-aware lossless splitting; 5 GB scale unproven.
- Small captures pay ~10–40 s fixed TShark overhead; 20k captures ~23–41 s.
- Detector universe is ~11 classes with fixed thresholds (DNS > 0.5 s, HTTP > 1.0 s, long names > 40 chars); basic SIP/RTP is covered, but no routing (BGP/OSPF/VRRP/STP), full VoIP/UC (SIP ladder/SDP↔RTP/RTCP/SIP-TLS), wireless, QUIC decryption, or SOC detection packs.
- No always-on `watch` daemon; live/remote capture is CLI-only and untested in this workspace without Npcap/remote hosts.
- Reports are evidence packs, not branded client deliverables; auto bottom-line prose is technical.
- No external human audit or public real-capture benchmark yet; reviewer evidence is from independent **AI reviewer agents** (disclosed), not human auditors.
- `--resume` on a completed case re-runs analysis; `verify` appends validator records to the ledger.

---

## Repository & trust

- [`LICENSE`](LICENSE) (MIT) · [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CHANGELOG.md`](CHANGELOG.md)
- CI: GitHub Actions matrix (Ubuntu/Windows, Python 3.11–3.13; macOS smoke), repo-hygiene/secrets check, build + SBOM.
- [`Dockerfile`](Dockerfile) for containerized triage (non-root; TShark 4.6.x from Wireshark's stable PPA).
- `python scripts/check_repo_hygiene.py` — fails on keys, personal paths, keylogs, or captures outside fixtures/samples.
- `python scripts/generate_sbom.py` — CycloneDX 1.5 SBOM (zero runtime deps; build-only deps listed).

---

## Tests

```bash
pytest -q
```

The suite covers **100 tests** (check `pytest --collect-only -q` for the exact count): synthetic fixtures (slow HTTP, DHCP, DNS, TLS, security, ARP, VoIP SIP/RTP), evidence validator/ledger/artifact anchors (unkeyed + HMAC), filter scope/passthrough, privacy/egress controls, MCP protocol/allowlist, provider adapters (local HTTP + scripted mock), parallel large-capture merge/boundary cases, batch/compare, SARIF/JUnit, capture-integrity preflight, and TLS/zero-window/capture-gap accuracy. See [`docs/FALSE_POSITIVE_SUITE.md`](docs/FALSE_POSITIVE_SUITE.md).

---

## Project layout

```text
src/sharksleuth/
  cli.py                 # commands: doctor/init/analyze/ask/filter/tls/batch/compare/report/verify/capture/skills/mcp
  wireshark.py           # safe tshark/capinfos/editcap/dumpcap wrappers
  case.py                # manifest, hash-chained ledger, HMAC option, artifact anchors
  tools.py               # typed tools shared by agent + MCP
  ci_formats.py          # SARIF 2.1.0 + JUnit XML
  workflows.py           # batch + compare
  analysis/              # census, detectors, evidence validator, pipeline, report renderer
  agent/                 # Lead -> validator -> second-pass Verifier loop, providers, prompts
  large_capture.py       # parallel chunk analysis with original-frame mapping
  mcp_server.py          # stdio MCP server
  filters.py             # scope-preserving NL filter builder
  tls_readiness.py       # TLS decryption readiness
  capture.py             # bounded live/remote capture broker
  doctor.py              # environment checks
  skills/                # 14 SKILL.md files
tests/                   # pytest suite + capture_factory.py + fixtures
scripts/                 # large-capture generator, benchmark, samples, SBOM, hygiene check
docs/                    # user guide, architecture, reviews, threat model, samples
examples/                # small synthetic captures for the quickstart
```

Wireshark/tshark is a separate open-source project by the Wireshark Foundation; SharkSleuth is not affiliated with or endorsed by it. License: MIT.
