# Industry & Professional Recommendations — December 2026

Six independent reviewer agents (run on **GLM-5.3 max** and **DeepSeek V4.1 Flash max**
via the production Cloudflare Workers AI endpoint) reviewed SharkSleuth against
what large organizations and daily practitioners require. These are independent
AI reviewers, **not** external human auditors; their value is in specific,
reproducible gaps and acceptance criteria. The December 2026 Reddit refresh
(`research/raw/05-reddit-refresh-2026-12.md`) was used as practitioner evidence.

## 1. Reviewer verdicts (before v0.2.0 hardening)

| Reviewer | Verdict | Core message |
|---|---|---|
| **Enterprise network architect** (20 yrs) | Not deployable today; championable after fixes | Deterministic-first shape is right, but distribution/SBOM/SECURITY, Linux parity, multi-vantage, routing/VoIP, change-window compare, and integrations are missing. "Ship items 1–5 and I'll take it through architecture review." |
| **Security architect / SOC manager** | 5/10; not approvable for enterprise | Deterministic core real; no SSO/RBAC/audit, unkeyed evidence overstated, `report-data.json` unanchored, TShark inherited provider secrets, redirects forwarded auth, literal `api_key`/plain HTTP allowed, default `internal` permitted cloud. |
| **SRE / platform lead** | 6.5/10 workstation tool, 3/10 org platform asset | Not on PyPI, no CI, no LICENSE/Docker/SBOM/CHANGELOG, no SARIF/JUnit, no batch/compare/index, small-capture latency, packet-count chunking, unproven 5 GB scale. |
| **OSS product / DevRel** | 6/10 product, 3/10 launch readiness | Evidence engine is real; repo reads like a self-validated research project. No LICENSE/CI/releases/samples; "agentic" headline is a liability in the 2026 AI backlash; "evidence ledger for tshark" is the right wedge. |
| **VoIP / UC engineer** | Design review | VoIP is the biggest unaddressed pain; trust only deterministic SIP ladder, per-SSRC RTP health, SDP↔RTP correlation, one-way/no-media with vantage caveats, SIP-TLS readiness. Do not claim root cause or carrier blame. |
| **Industry fact-checker** | Reality check | Narrow claims are supported (TLS mechanics, bounded 1.2M synthetic); overstatements: "second-pass LLM Verifier", "tamper-evident" unkeyed, "security-first" denylist, "production-usable" without scope. "10/10" honestly means best-in-class evidence discipline at its scope, not enterprise daily driver. |

## 2. Common must-do recommendations (merged)

1. **Repo trust & distribution:** LICENSE, git history, CI matrix, SECURITY.md,
   CONTRIBUTING, CHANGELOG, templates, SBOM, Dockerfile, release workflow, PyPI
   trusted publishing; README repositioned with sample reports and honest limits.
2. **Public evidence pack:** checked-in sample reports, false-positive/accuracy
   regression suite, threat model, reproducible benchmark, real-provider LLM eval.
3. **Security hardening:** sanitized subprocess environment, block redirects,
   reject literal keys/plaintext remote HTTP, local-only default, anchor
   `report-data.json`, optional HMAC-keyed ledger/anchors, rename overclaimed
   "second-pass LLM Verifier".
4. **CI/automation:** SARIF 2.1.0 + JUnit, `--fail-on` gates (already added),
   `batch` and `compare`, client/engagement metadata.
5. **Accuracy preflight:** asymmetric one-sided TCP capture and small snaplen
   detection before blaming TCP labels.
6. **Real end-to-end validation:** real production LLM provider runs (GLM-5.3 and
   DeepSeek V4.1 Flash) plus clean-venv wheel install and container smoke test.
7. **Explicitly deferred / honestly scoped:** multi-capture correlation,
   session-aware lossless splitter, always-on watch, routing (BGP/OSPF/VRRP/STP)
   and VoIP/SIP/RTP detector packs, QUIC decryption, SOC detections, SSO/RBAC/KMS,
   external human audit, public 5 GB benchmark.

## 3. What v0.2.0 implements

- Repo trust files, CI/release/security workflows, Dockerfile, SBOM, hygiene
  script, sample reports, threat model, false-positive suite, benchmark script.
- Security: subprocess env sanitization; redirect refusal; literal key/plain HTTP
  rejection; `local_only` default; `urlencoded-form*`/`mime_multipart.*` blocking;
  `report-data.json` anchor; optional HMAC-SHA256 keyed integrity; verifier
  echo-prose fail-closed; "second-pass LLM audit (Verifier)" relabeling.
- CI/UX: SARIF + JUnit; batch + compare; client/engagement/analyst/scope report
  metadata; capture-integrity preflight; basic VoIP pack (SIP failures/retrans,
  per-SSRC RTP gaps/jitter, one-way RTP caveat); real-LLM citation-preservation
  fix; scope-preserving filter builder (from the practitioner round).
- Validation: full test suite (100 tests) plus real Cloudflare production LLM runs.

## 4. Remaining roadmap (ranked)

1. Session-aware lossless parallel splitter + packet-count reconciliation + 5 GB benchmark.
2. Multi-capture/vantage correlation (client+server, clock skew, cross-file keylogs) + compare integration.
3. Full VoIP/SIP/RTP deterministic pack (basic SIP failures/retrans + per-SSRC RTP gaps/jitter/one-way shipped in v0.2.0; SIP ladder, SDP↔RTP correlation, RTCP, SIP-TLS/SRTP readiness remain).
4. Routing pack (BGP NOTIFICATION, OSPF, VRRP, STP) with synthetic fixtures.
5. Always-on `watch`/ring-buffer service + process attribution ingest.
6. Enterprise IAM/audit/KMS/WORM evidence, SSO/RBAC (separate deployment profile).
7. External human audit, public labeled corpus, 5–10 GB real-capture benchmark.
8. QUIC/HTTP3 decryption readiness via tshark keylog; typed Decode As.
