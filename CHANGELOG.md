# Changelog

All notable changes to SharkSleuth are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [0.2.0] — 2026-12-20

Production-hardening release driven by five practitioner reviews, six industry
reviewers (all independent AI reviewer agents, not human auditors), and a fresh
Reddit pain-point refresh.

### Added

- **CI formats:** `analyze --sarif <path>` (SARIF 2.1.0) and `--junit <path>`
  (JUnit XML; failures reflect `--fail-on`), plus `--client`, `--engagement`,
  `--analyst`, and `--scope` report header metadata.
- **Workflows:** `sharksleuth batch <paths> --out <dir>` (per-case reports +
  `batch-summary.csv`/`.json`) and `sharksleuth compare <left> <right>
  [--fail-on-regression]` for before/after capture or case diffs.
- **Capture-integrity preflight:** asymmetric one-sided TCP capture detection
  and small-snaplen disclosure, with caveats added to TCP retransmission /
  zero-window findings.
- **Basic VoIP pack:** SIP final failure responses (401/407 excluded), SIP
  retransmissions, per-SSRC RTP gaps/duplicates/jitter (8 kHz codecs), and
  single-direction RTP (one-way audio / one-sided capture) with caveats.
  Non-VoIP captures get a `not_applicable` coverage row and no extra query.
- **Keyed evidence option:** set `SHARKSLEUTH_SIGNING_KEY` before case creation
  to use HMAC-SHA256 for the query chain and artifact anchors (ledger,
  `findings.json`, `coverage.json`, `artifacts/report-data.json`). `verify`
  requires the matching key for keyed cases.
- **Report-data anchor:** `artifacts/report-data.json` is now anchored in the
  manifest; tampering with the narrative cache fails `verify`/`report`.
- **Distribution & trust files:** `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`,
  `CHANGELOG.md`, GitHub Actions CI/release/security workflows, Dockerfile,
  issue/PR templates, SBOM generator, benchmark/sample-report scripts, threat
  model, false-positive suite documentation, and checked-in sample reports.
- **TLS next steps:** `tls check` prints `NEXT STEPS` (keylog/`SSLKEYLOGFILE`
  guidance, handshake/QUIC branches) and supports `--fail-on-alerts` (exit 3).
- **Real-provider evaluation:** production Cloudflare Workers AI runs with
  GLM-5.3 and DeepSeek V4.1 Flash are documented in `docs/REAL_LLM_EVAL.md`.

### Security

- All child Wireshark processes (`run_subprocess`, streaming census/field
  extraction `Popen`, live/remote capture) receive a sanitized environment with
  provider/cloud tokens, signing keys, keylog paths, proxy credentials, and
  infra secrets removed.
- Provider HTTP redirects are refused so `Authorization`/`x-api-key` headers are
  never forwarded to another host.
- Literal `api_key` values in config profiles and plain `http://` remote
  endpoints are rejected; default `privacy.data_class` is now `local_only`
  (explicit opt-in required for cloud processing); whitespace-padded values
  cannot bypass the policy.
- `urlencoded-form`, `urlencoded-form.key`/`.value`, `mime_multipart.*`,
  `http.request.uri.query.*`, `http.referer`, `sip.auth.*`, `sip.msg_body`,
  `snmp.community`, and `sdp.crypto.master_key` fields are blocked from
  `query_packets`; query redaction covers `code`, `key`, `otp`, `SAMLResponse`,
  `ticket`, `assertion`, `jwt`, `sso`, and `nonce` parameters.
- Keyed HMAC integrity: a key-holding verifier refuses a manifest downgraded to
  `unkeyed`; `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1` enforces keyed evidence without
  holding the key. `report --allow-modified` without the key no longer corrupts
  keyed `report-data.json` anchors.
- Project-local `./sharksleuth.toml` is not auto-loaded unless
  `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`.
- `compare` validates artifact anchors and ledger before reading a saved case;
  Markdown report/compare text neutralizes link syntax; batch CSV prefixes
  formula-triggering cells.
- LLM Verifier echo-prose bypass fixed: the unique schema-matching JSON object
  must be the final non-whitespace content.

### Changed

- Relabeled "Independent Verifier" to "second-pass LLM audit (Verifier)" in
  code, coverage rows, and docs to avoid overstating independence.
- `report` now fails closed on artifact-anchor mismatches; `--allow-modified`
  renders with a disclosure. `verify` fails closed before re-running queries.
- Offline filter builder rewritten to preserve scope: plural status codes
  (`HTTP 500s`), numeric thresholds (`DNS slower than 2s`), `tcp.stream == N`,
  directional/bidirectional host pairs, TLD suffixes (`.ru`), DNS/TCP/DHCP
  problem phrases, DNS tunnel/long-name/TXT, raw display-filter passthrough,
  and fail-closed unmappable requests. `filter --examples` added.
- Uniform `--json` error envelope (`{"ok": false, "error": ..., "exit_code": 2}`)
  for handled CLI errors; `--fail-on` on `analyze`/`ask` exits 3; `--require-llm`
  and unknown `SHARKSLEUTH_PROFILE` fail closed; invalid profiles no longer
  create orphan case directories.
- Reports render `First packet (UTC)` / `Last packet (UTC)`, disclose TCP capture
  gaps (`Previous segment not captured`), report zero-window reopening frame and
  duration, and note when `wireshark` is not on PATH.
- Agent merge preserves deterministic candidates' validator-verified citations
  when the Lead refines prose (real LLM runs no longer lose valid findings by
  citing a broad query ID).
- Version bumped to 0.2.0.

## [0.1.0] — 2026-12-19

Initial release: deterministic single-pass triage, coverage/query ledgers,
Lead → validator → Verifier agent loop, typed tools + MCP stdio server, TLS
readiness checks, parallel large-capture mode, 14-skill pack, and tests.
