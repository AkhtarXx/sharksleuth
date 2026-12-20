# Real-Provider LLM Evaluation (December 2026)

SharkSleuth's unit tests use a scripted mock provider and a real local HTTP
OpenAI-compatible server. This page records **production endpoint** runs against
Cloudflare Workers AI's OpenAI-compatible API (`/client/v4/accounts/<id>/ai/v1`)
with large tool-calling models. API tokens were supplied via environment
variables at run time; no keys are stored in the repo, case artifacts, or logs.

## Results

Summary JSON: [`docs/REAL_LLM_EVAL.json`](REAL_LLM_EVAL.json) (two self-reported runs; no keys or transcripts stored).

| Model | Capture / question | Exit | Wall | Verifier | Findings reported | Notes |
|---|---|---|---:|---|---|---|
| **GLM-5.3** (`@cf/zai-org/glm-5.3`) | `examples/slow_http.pcap` — "Why is the app slow?" | 0 | 156.2 s | **passed** (3/3) | 3/3 verified | Verifier independently re-ran tools and confirmed frames 16/21/34/36/37/8/4/6/46, zero-window duration 0.936 s, TTFB 0.021 s vs 1.113 s total, and capture-gap caveat. |
| **DeepSeek V4.1 Flash** (`@cf/deepseek-ai/deepseek-v4.1-flash-1214`) | `examples/security.pcap` — "Did any credentials leak? What should I fix first?" | 0 | 178.1 s | **passed** (5 checked) | 4 verified findings | Lead refined findings into a critical cleartext-credential-leak finding, gateway ARP conflict, DNS-tunneling indicator, and 6-port SYN sweep. |

### Bug found and fixed by the real DeepSeek run

The first DeepSeek run returned `verifier_status = unresolved`: the Lead refined
existing deterministic findings but replaced their validator-verified citations
with a broad `Q-001` query ID, so the deterministic validator withheld valid
findings (`cited frames not present in cited query rows`). The Verifier had
actually audited and passed them. Fix: when the Lead refines an existing
deterministic candidate, prose/severity/status/limitations may change, but the
candidate's `frames`, `streams`, `query_ids`, `fields`, and `evidence` are
preserved. Re-running the same production DeepSeek prompt then produced
**verifier passed** and all findings reported, with no withheld limitations.
Regression test: `tests/test_hardening.py::test_lead_refinement_cannot_overwrite_deterministic_citations`.

## What this proves — and what it does not

**Proven:** the provider adapter, tool-calling loop, deterministic validator,
second-pass LLM audit, and report rendering work end-to-end against a real
production LLM endpoint with large models; real models can refine deterministic
findings without losing citations; fail-closed behavior is real when citations
are wrong.

**Not proven:** no broad benchmark across models/captures, no cost/latency SLO,
no evaluation of open-weight/local models, no claim of "zero hallucinations".
Results vary by model, temperature, and provider version. Use the included
scripts/commands to reproduce with your own provider and pin a model.

## Reproduce

1. Create a config profile with `provider = "openai_compatible"`, `protocol =
   "chat_completions"`, the provider `base_url`, `api_key_env = "<ENV_VAR>"`,
   and a tool-capable `model`. Set `privacy.data_class = "internal"` (or
   `"public"`) explicitly — the default is `local_only`.
2. Set the API key environment variable.
3. Run:

```bash
sharksleuth ask examples/slow_http.pcap "Why is the app slow?" --profile <name> --json
sharksleuth ask examples/security.pcap "Did any credentials leak? What should I fix first?" --profile <name> --json
```

For offline reproducibility, the test suite's `tests/test_agent.py` exercises a
real local HTTP OpenAI-compatible server end-to-end.
