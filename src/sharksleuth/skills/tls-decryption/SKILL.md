---
name: tls-decryption
description: "Attempt authorized TLS decryption with a keylog or pcapng DSB, verify which flows decrypt, diagnose failures, and report decrypted-versus-residual coverage without exposing secrets."
---

# TLS Decryption

## When to use / trigger symptoms

Use when a capture contains TLS, HTTPS, HTTP/2, HTTP/3, or QUIC; plaintext `http.*` fields are empty on 443; a user asks "can we decrypt this?"; TLS alerts, a keylog/DSB, or a payload question from `http-web-triage`/`slow-app-triage` appears. Also use to produce decryption-coverage statements before payload claims.

## Inputs and required scope

- Original capture (read-only), manifest, tool versions; scope: all TLS flows or named SNI/stream/time subset; vantage and handshake presence.
- Authorized keylog path or approval to use an existing DSB; ownership, data class, approval ID for key use outside pre-approved scope, retention; working directory for a pcapng copy. Embedded secrets are local-only and never shareable. A server private key cannot decrypt TLS 1.3 or (EC)DHE TLS 1.2.

## Procedure

1. **Gate on authorization and secret handling.** Confirm approval, scope, owner, data class, retention. Treat the keylog as an owner-only secret: do not read/print contents into context, do not copy it into reports, log its path only as `<KEYLOG>`. If approval is missing, stop and state what is required.
2. **Inventory flows and readiness.** List ClientHellos (SNI, Client Random, `tcp.stream`, endpoints), ServerHellos (version/cipher), and alerts. Inventory QUIC/HTTP/3 separately on UDP/443; never map QUIC to `tcp.stream`. Confirm handshake presence, intact TCP reassembly, and matching secrets: TLS 1.2 `CLIENT_RANDOM`; TLS 1.3 `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET`. RSA keys only help legacy non-(EC)DHE, non-resumed TLS ≤1.2.
3. **Decrypt.** Prefer `editcap --inject-secrets tls,<keylog> <capture> <working>/decrypted.pcapng` (pcapng output; original untouched). Or pass `-o "tls.keylog_file:C:/keys/sslkeylog.txt"` explicitly: tshark does not read the `SSLKEYLOGFILE` environment variable. Split chunks each need their own handshake.
4. **Verify plaintext.** Query `http.request`, `http2.headers.method`, and `http3.headers.method` with frame, stream, protocol, and header fields. HTTP/1.1 uses `http.*`, HTTP/2 `http2.*`, HTTP/3 `http3.*`. No plaintext does not mean no traffic; it may be residual encryption.
5. **Diagnose failures with a bounded debug run.** Find the exact debug preference via `tshark -G currentprefs` filtered for `tls.*debug` (notes differ: `tls.debug_file` vs `tls.debug_logfile`). Write the debug log to a local case path only (sensitive), bound the run, and classify: no handshake, no matching key, truncation/missing segment, missing TLS 1.3 secrets, QUIC unsupported, wrong decode.
6. **Compute coverage and clean up.** Denominator: TLS flows in scope (unique `tcp.stream` for TCP/TLS; QUIC separately via `-z conv,udp` and verified fields). Numerator: flows showing decrypted application fields. List residual flows with SNI/endpoints and reason. Record working-copy SHA-256, frame count, DSB count, manifest `decryption` metadata; delete debug logs/DSB copy per retention; ensure no keylog content/path leaked into findings or logs.

## Key TShark commands / display filters

```bash
# TLS inventory
tshark -n -r capture.pcapng -Y "tls.handshake.type == 1" -T fields -E header=y -E "separator=," -e frame.number -e tcp.stream -e ip.src -e ip.dst -e tls.handshake.extensions_server_name -e tls.handshake.random
tshark -n -r capture.pcapng -Y "tls.alert_message.desc" -T fields -E "separator=," -e frame.number -e ip.src -e tls.alert_message.level -e tls.alert_message.desc
# Self-contained working copy (pcapng only; keep local; never share)
editcap --inject-secrets tls,keys.txt capture.pcapng working/decrypted.pcapng
# Or pass keylog per call (forward slashes in preference path)
tshark -n -r capture.pcapng -o "tls.keylog_file:C:/keys/sslkeylog.txt" -Y "http.request || http2.headers.method || http3.headers.method" -T fields -e frame.number -e tcp.stream -e _ws.col.protocol -e http.host -e http.request.uri -e http2.headers.method -e http2.headers.path -e http3.headers.method
# Verify DSB counts and find the debug preference (POSIX: grep -i 'tls.*debug')
capinfos -I -D working/decrypted.pcapng
tshark -G currentprefs | Select-String -Pattern 'tls.*debug'
```

**Notes.** Pass the found debug preference as `-o "<exact-pref>:C:/cases/001/tls-debug.log"` with a bounded run. Verify fields via `tshark -G fields,tls.`, `-G fields,http2.`, `-G fields,http3.`; `--json-compact` and some HTTP/3 fields are version-dependent. `-z` ignores `-Y`; `-2` needs seekable files. On PowerShell, quote `-E "separator=,"` and preference paths, or pass argv arrays.

## Decision tree / what evidence distinguishes hypotheses

| Observation | Interpretation | Next evidence |
|---|---|---|
| ClientHello, no ServerHello; RST/no reply | Pre-TLS failure, middlebox, listener, filtering, reachability/MTU | Alert/handshake frames, SYN timeline, two-point capture |
| Alert 40/70; 42/45/46/48 after Certificate; 112/116 | Version/cipher mismatch; chain/trust/expiry/hostname; SNI/vhost; missing client cert | Offered vs selected version/cipher; certificate chain; endpoint config |
| Some flows decrypt, others do not | Partial coverage; no plaintext claims for residual | Map each residual flow to no-handshake/no-key/truncation/QUIC |
| Handshake present, matching key, no plaintext | Missing/truncated segments, reassembly failure, split capture, wrong decode, unsupported QUIC | Debug log, contiguity/truncation checks, bounded follow |
| Client Random absent from keylog | Wrong keylog/session, keys not flushed, late keylog, TLS 1.3 labels missing | Keylog provenance/timing; regenerate with client `SSLKEYLOGFILE`; never print keys |

## Common false leads

- A server private key cannot decrypt TLS 1.3 or (EC)DHE/resumed TLS 1.2. Setting `SSLKEYLOGFILE` for tshark does nothing; tshark reads only the explicit preference or DSB. Keylogs must be flushed and contain the matching session.
- Late keylogs, missing handshakes, truncation, or missing segments silently yield no plaintext; DSB presence does not prove validity/coverage.
- `http.request` is empty for HTTPS; HTTP/2/3 need `http2.*`/`http3.*`; non-standard ports may need decode-as. Alert 40 does not name the parameter; TLS 1.3 alerts may appear as "Encrypted Alert."
- `--discard-all-secrets` does not remove secrets injected in the same command and does not make a DSB copy shareable. Debug pref names vary by version; do not guess. QUIC flows are not in `tcp.stream`.

## Evidence and reporting requirements

Report total TLS flows in scope, decrypted flows, residual flows with reasons, and SNI/stream/frame IDs for both. Cite handshake/alert frames, working-copy SHA-256, DSB count, tool versions, query IDs. State keylog provenance and approval ID without key material or paths. Make no plaintext claims for residual flows. List next steps (complete handshake capture, client keylog, QUIC support check, two-point capture).

## Safety and approval notes

Key use outside pre-approved scope is Tier 1 and requires explicit human approval; decrypt only authorized traffic. Keylogs and DSB copies are local-only secrets with restrictive ACLs and short retention; never put them in shared artifacts, reports, cloud prompts, or version control. Delete temporary debug logs/DSB copies when done. Keep `confidential`/`local_only` captures local; no injection, replay, or active probing.
