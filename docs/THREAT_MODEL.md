# SharkSleuth Threat Model (v0.2.0)

This document describes what SharkSleuth protects, what it explicitly does **not**
protect, and how the controls are tested. It is aimed at security reviewers and
enterprise architects.

## 1. Assets

| Asset | Sensitivity | Where it lives |
|---|---|---|
| Original packet capture | High (may contain credentials/PII) | User path; never modified |
| Decrypted working copy | Critical | Case `working/` (only with `--keylog`) |
| TLS keylog | Critical | User path; path redacted from all artifacts; never sent to model |
| Provider API keys / signing key | Critical | Environment variables only; never written to case/config |
| Case artifacts (`manifest.json`, `queries.jsonl`, `findings.json`, `coverage.json`, `artifacts/report-data.json`, `report/`) | High (evidence integrity) | Case directory |
| Capture-derived tool output sent to an LLM | High | In-memory / provider request |
| MCP server process | High (local file read + subprocess) | User machine; stdio only |

## 2. Trust boundaries and adversary model

1. **The capture is hostile.** Frames, protocol strings, DNS names, HTTP bodies,
   and expert messages are attacker-controlled. TShark parses them natively.
2. **The LLM (Lead or Verifier) is untrusted.** It may hallucinate, be prompt-injected
   by packet data, or return malformed/echoed JSON. It has no shell, no raw bytes,
   no keylog path, and no caller-chosen paths/URLs.
3. **The MCP host is untrusted for prose.** The host AI owns its own chat output;
   SharkSleuth validates deterministic findings and server-rendered reports, not
   the host's chat prose.
4. **The local filesystem/case directory is semi-trusted.** Another local user or
   administrator may edit files. Without a signing key, hash chains/anchors detect
   accidental or naive edits only.
5. **Child Wireshark processes are untrusted consumers of secrets.** They must not
   inherit provider tokens, signing keys, or keylog paths.
6. **The network/provider is semi-trusted.** Remote endpoints must be HTTPS; HTTP
   redirects must not forward auth headers.

## 3. Controls (and where they are tested)

| Threat | Control | Test / evidence |
|---|---|---|
| Credentials in structured tool output | `query_packets` blocks auth/cookie/URI-query/raw-payload/FTP/SMTP/JSON/XML/SIP/Telnet/`urlencoded-form.*`/`mime_multipart.*` fields | `tests/test_hardening.py`, `tests/test_practitioner_fixes.py` |
| Credentials in text (`tshark -V`, streams, ledger, report) | Redaction of auth schemes, cookies, API-key headers, FTP `PASS`, Redis `AUTH`, IMAP `LOGIN`, JSON/XML secret keys, form secrets, secret-looking path segments | `tests/test_hardening.py` |
| Raw bytes / hex leakage | `follow_stream` ascii/utf-8 only; `frame_inspect(include_bytes=true)` disabled | `tests/test_hardening.py` |
| Prompt injection via packet text | Nonce-tagged untrusted fences; typed tools; no shell; verifier fail-closed; echoed-schema + contradicting prose rejected | `tests/test_hardening.py`, `tests/test_practitioner_fixes.py` |
| Fabricated findings/citations | Deterministic validator re-checks frames/streams/query IDs; `verify` never promotes withheld findings; Lead refinement cannot overwrite deterministic citations | `tests/test_agent.py`, `tests/test_hardening.py` |
| Case artifact tampering | Hash-chained query ledger + manifest anchors for findings/coverage/report-data; `verify` fails closed; `report` fails closed unless `--allow-modified` | `tests/test_practitioner_fixes.py`, `tests/test_hardening.py` |
| Local admin rewriting ledger+manifest | Optional keyed HMAC-SHA256 (`SHARKSLEUTH_SIGNING_KEY`) for chain and anchors; key_id mismatch/missing key fails closed; a key-holding verifier refuses an unkeyed manifest (downgrade), and `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1` enforces keyed evidence without the key | `tests/test_practitioner_fixes.py` |
| Provider key leakage to TShark/editcap | Sanitized subprocess environment removes API keys/tokens/signing keys/keylog paths | `tests/test_practitioner_fixes.py` |
| Auth header forwarded on redirect | Custom `HTTPRedirectHandler` refuses all redirects | `tests/test_practitioner_fixes.py` |
| Plaintext remote provider / literal key | `check_privacy_policy` rejects non-loopback `http://` and literal `api_key`; default `data_class=local_only` | `tests/test_practitioner_fixes.py` |
| Path traversal / disallowed capture | MCP `--allow-dir` canonicalization, magic-byte preflight, size cap; capture tools never exposed | `tests/test_hardening.py`, `tests/test_mcp_cli.py` |
| Report XSS | All report fields escaped; LLM prose gated and URL/control chars neutralized | `tests/test_unit.py`, `tests/test_hardening.py` |
| Keylog path leakage | Keylog path redacted from argv/logs/artifacts; never in tool schemas; working copy marked sensitive | `tests/test_hardening.py` |
| TLS decryption overclaim | Decryption verified by Client Random match + plaintext HTTP on TLS frames; unrelated cleartext not counted | `tests/test_integration.py` |
| One-sided tap / snaplen overclaim | Capture-integrity preflight flags asymmetric TCP flows and small snaplen; TCP findings add caveat | `tests/test_practitioner_fixes.py` |

## 4. Out of scope / residual risks

- **Native dissector exploits.** Wireshark/tshark has a history of memory-safety
  bugs. Pin a current release, run as an unprivileged user, and use a container
  or sandbox for hostile captures. SharkSleuth does not sandbox TShark.
- **Malicious local administrator.** Without `SHARKSLEUTH_SIGNING_KEY` (or a
  verifier policy `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1`), a writer who rewrites
  manifest, ledger, and artifacts defeats unkeyed hash checks. Keyed mode binds
  integrity to a key held outside the case; a key-holding verifier rejects a
  manifest flipped to unkeyed. The key is held in the process environment — use
  OS key management and separate storage for high-assurance evidence.
- **Config auto-loading.** A project-local `./sharksleuth.toml` is ignored unless
  `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`; use `--config`, `SHARKSLEUTH_CONFIG`, or the
  user config path so an untrusted working directory cannot redirect secrets.
- **Court-admissible chain of custody.** No RFC 3161 timestamp, WORM storage,
  hardware-backed signature, or legal custody log is implemented.
- **Denylist completeness.** Credential blocking is pattern/field-name based; a
  protocol with an unlisted sensitive field can still leak. A per-protocol
  allowlist is future work.
- **LLM semantic errors.** A second-pass LLM audit reduces but does not eliminate
  wrong prose; deterministic findings and human review remain authoritative.
- **MCP host mode.** The server does not run the LLM Verifier in host mode and
  cannot validate the host's chat prose. `--no-verify` is an explicit preview mode.
- **Enterprise IAM / multi-tenancy.** No SSO/RBAC, encryption at rest, audit
  daemon, retention/legal hold, or shared case store.

## 5. Security testing

- `python scripts/check_repo_hygiene.py` scans for keys, personal paths, keylogs,
  and disallowed captures (run in CI).
- Unit/integration tests cover the controls above with synthetic captures.
- Real-provider testing used production Cloudflare Workers AI endpoints; no keys
  are stored in the repo or case artifacts.
