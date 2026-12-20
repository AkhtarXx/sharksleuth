# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | Yes (security fixes) |
| 0.1.x | No |

## Reporting a vulnerability

Please do **not** open a public issue for a vulnerability. Use GitHub's private
vulnerability reporting on this repository (Security → Report a vulnerability)
or open a private Security Advisory. Include:

- affected version/commit and OS;
- a minimal reproduction (synthetic pcap or command line);
- impact (credential disclosure, evidence tampering, command execution, etc.);
- whether the issue requires a malicious capture, a malicious model/provider,
  or local access to the case directory.

We aim to acknowledge within 3 business days and provide a remediation plan
within 10 business days. Please allow a coordinated disclosure window before
publishing details. Do not include real customer captures, API keys, or keylogs
in reports; generate synthetic reproductions.

## Security model and known boundaries

SharkSleuth is a local-first triage tool that orchestrates Wireshark CLI tools
(`tshark`, `capinfos`, `editcap`, `dumpcap`) and optionally calls an LLM provider.

- **No shell:** Wireshark tools run with argv lists (`shell=False`). The agent/MCP
  tool surface has no raw shell or raw `tshark` passthrough.
- **Subprocess environment:** child Wireshark processes receive a sanitized
  environment with provider/cloud tokens, signing keys, and keylog paths removed.
- **Provider egress:** remote providers require HTTPS (plain `http://` is allowed
  only for loopback/local runtimes), HTTP redirects are refused so auth headers
  are never forwarded, literal `api_key` values in config profiles are rejected,
  and the default `privacy.data_class` is `local_only` (explicit opt-in required
  for cloud processing).
- **Credential handling:** `query_packets` blocks known credential/payload fields
  (HTTP auth/cookies, HTTP/2/3 header values, URI query strings, raw payloads,
  FTP/SMTP arguments, JSON/XML values, SIP auth, Telnet data, `urlencoded-form.*`,
  `mime_multipart.*`). Evidence rows are redacted before ledger/report/model use.
  The field policy is a denylist, not a per-protocol allowlist; treat it as
  defense-in-depth, not a guarantee.
- **Evidence integrity:** the query ledger is hash-chained and `findings.json`,
  `coverage.json`, and `artifacts/report-data.json` are anchored in the manifest.
  Set `SHARKSLEUTH_SIGNING_KEY` before case creation to use HMAC-SHA256 (keyed)
  anchors and chain hashes; `verify` then fails without the matching key. If the
  signing key is present, an unkeyed manifest is refused (keyed→unkeyed downgrade
  detection); set `SHARKSLEUTH_REQUIRE_SIGNING_KEY=1` to require keyed evidence
  without holding the key. Without a key or that policy flag, unkeyed anchors
  detect accidental/naive edits only — they are **not** a defense against a local
  administrator who rewrites the manifest (there is no external trust anchor).
- **Config trust:** a project-local `./sharksleuth.toml` is **not** auto-loaded
  from the current directory unless `SHARKSLEUTH_ALLOW_CWD_CONFIG=1`, so running
  in an untrusted repo cannot redirect API-key environment variables to an
  attacker endpoint. Use `--config`, `SHARKSLEUTH_CONFIG`, or
  `~/.sharksleuth/config.toml`.
- **LLM boundary:** packet-derived tool output is marked untrusted and fenced;
  a fresh-context LLM Verifier audits findings before they are reported; malformed,
  ambiguous, or echoed-contradictory verifier output fails closed. In MCP host
  mode the server does not run the LLM Verifier; reports state this. `--no-verify`
  is an explicit preview mode.
- **Native parser risk:** Wireshark/tshark dissectors process untrusted captures
  and have a history of memory-safety advisories. Use a current Wireshark release
  (5.0.1/4.6.11 or newer; the Docker image uses 4.6.x from Wireshark's stable
  PPA), run as a normal user, and sandbox/containerize when analyzing hostile
  captures.
- **Live/remote capture:** CLI-only, bounded, requires `--yes`; never exposed to
  the agent or MCP surface.

## Not in scope / not claimed

- Court-admissible chain of custody, hardware-backed signatures, RFC 3161
  timestamps, WORM storage, SSO/RBAC, multi-tenant isolation, or KMS encryption.
- Malware classification, SOC/NDR detection coverage, or auto-remediation.
- Protection of a case directory from a user who can rewrite both artifacts and
  the manifest (use `SHARKSLEUTH_SIGNING_KEY` and store the key outside the case).
- Real captures or keylogs: never commit them; use the synthetic fixtures.
