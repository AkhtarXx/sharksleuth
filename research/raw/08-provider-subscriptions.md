# AI Provider and Subscription Integration for a Wireshark Agent

*Research note 08. Official documentation checked **2026-12-18**; details change quickly, so re-verify before release.*

## Executive summary

- **Subscriptions are not general API keys, with 2026 exceptions.** OpenAI Plus and Anthropic Pro include no API credits. OpenAI Pro ($100/$200/$500), eligible Business, and Anthropic Max/Ultra/Team include limited monthly API credits tied to an API/Console organization, excluding most Codex/Claude Code interactive use.
- **Official plan-use routes are vendor-controlled.** OpenAI SIWC covers eligible Plus/Pro in open-source/local apps; paid/hosted apps need partner onboarding. Anthropic allows unmodified Claude Code with each user's own login but bars third-party Claude.ai login or subscription-token handling. Google's Antigravity CLI permits unmodified headless/subagent use, not OAuth-token reuse or raw proxying.
- **Never extract cookies, session tokens, `~/.codex/auth.json`, Claude OAuth tokens, or Antigravity keyring entries.** That risks bans and violates terms.
- **"OpenAI-compatible" is a spectrum:** most support Chat Completions, OpenAI's GPT-6 Astra/6.1 Sol need Responses for tools, and Anthropic's compat layer lacks Responses. Support both or use a gateway; feature-detect per model.
- **Recommended:** API-key-first model layer, optional SIWC/CLI backends, optional LiteLLM/OpenRouter gateway, local-only route for sensitive pcaps, and no cloud fallback for confidential captures.

## 1. Subscription versus API: current facts

### OpenAI

ChatGPT and the API Platform bill separately; API credits belong to an API organization, not a ChatGPT balance. **Plus, Go, Free, Enterprise, Edu, and legacy Codex seats receive no API credits.** Eligible **Pro 100/200/500** plans and **Business** paid Standard/Premium seats can claim credits after seven paid days if one owner controls both sides: $100/$200/$500 for Pro; $20/$100 per Business seat, pooled and capped at $500 per workspace per month ($6,000/year for prepaid annual Business). Grants are prorated, do not roll over, and unused promotional credits vanish if unlinked. They fund API Platform usage, **not Codex via API keys**, and do not raise ChatGPT/Codex limits. With no credits, calls return 429 `credit_balance_exhausted`.

Separately, **SIWC** lets eligible Plus/Pro users spend plan allowance in participating apps. The open-source/local flow (open to all open-source partners and selected private clients) uses dynamic OAuth registration, PKCE, a `127.0.0.1` loopback callback, and no client secret, with scopes `openid profile email offline_access resource.invoke chatgpt.tokens.use.direct`. Inference calls `POST https://api.openai.com/v1/responses` with the OAuth token, `store:false`, `stream:true`. This **preview** omits fields including `temperature`, `top_p`, `max_output_tokens`, `previous_response_id`, `conversation`, `prompt_cache_retention`, and `metadata`; function/custom tools must be namespaced or in `additional_tools`; image generation, file search, Code Interpreter, native computer use, hosted MCP/connectors, and `tool_search` are unsupported; inputs are limited to accepted text, images, and files (no audio/video, Files upload, or transcription). Plus shares one five-hour limit across apps; Pro has no five-hour limit. Commercial partners are in limited trial, and **paid or remotely hosted apps need the partner interest form**.

Codex CLI supports ChatGPT sign-in (plan allowance) or an API key (API billing); Codex SDK and `codex exec` support scripting. But app-server ChatGPT auth is **"never permitted for commercial or hosted services"**; local/open-source apps should migrate to SIWC. Apps SDK, connectors, and AgentKit extend OpenAI surfaces; they are not a general subscription-to-API bridge.

### Anthropic

Claude plans and Console/API bill separately. **Max, Ultra, and Team** include monthly Claude Platform credits: Max $100, Ultra $200, Team $20 per Standard and $100 per Premium seat (pooled, cap $500), after seven days and linked to one Console organization. They expire each cycle, do not roll over, and cover the Claude API, Playground, Managed Agents, and Agent SDK (including `claude -p` with a linked API key). They exclude interactive Claude Code, extra Claude app usage, Bedrock/Vertex/Foundry, and third-party linked billing. **Pro, Free, and Enterprise are ineligible.**

Claude Code is included in Pro/Max/Ultra for ordinary use with shared limits; `ANTHROPIC_API_KEY` makes it bill the API instead. Anthropic's legal guidance says OAuth is exclusively for subscribers using Claude Code and native Anthropic apps. Third-party developers, including Agent SDK users, **must use Console API keys or supported cloud credentials**; Anthropic "does not permit third-party developers to offer Claude.ai login into their own applications, or to route requests through Free, Pro, Max, or Ultra plan credentials on behalf of their users," and forbids collecting, storing, or intermediating Claude.ai credentials or session tokens. Consumer terms also bar automated access except via API key or explicit permission.

Sanctioned exception: a product may preinstall or run the **unmodified** Claude Code binary, but may not modify it, disable any auth method, or pay for, resell, or intermediate usage. Each user authenticates with their own API key, subscription, or cloud credentials, billed directly to them; do not imply Anthropic endorsement.

### Google

Google AI Pro/Ultra (successor branding to Google One AI Premium) covers the Gemini app, higher AI Studio limits, Antigravity quotas, and more. It is **not** a Gemini API key or credit balance. Gemini API access uses a Google AI Studio key with free and paid tiers. Free/unpaid API and AI Studio content may train Google products and be read by reviewers; paid-tier API usage is not used for improvement. Never send confidential pcaps to the free tier.

Gemini API's OpenAI-compatible layer at `https://generativelanguage.googleapis.com/v1beta/openai/` supports Chat Completions, streaming, function calling, structured outputs, images, audio, embeddings, and `reasoning_effort` mapping to thinking levels. It is beta, silently ignores some unsupported parameters, and has no Responses API.

On **June 18, 2026**, Gemini CLI and Code Assist IDE extensions stopped serving free individual, Google AI Pro, and Google AI Ultra accounts. Gemini CLI now targets Code Assist Standard/Enterprise and paid Gemini/Vertex API keys. Consumers moved to **Antigravity CLI (`agy`)**, supporting personal Google accounts (Free/Pro/Ultra), headless `agy -p` with JSON/stream-JSON/schema output, or a Gemini API key (`modelProvider:"gemini"` + `GEMINI_API_KEY`). Antigravity's terms prohibit using its OAuth tokens outside the official runtime, repurposing its harness as a raw model proxy, or pooling/reselling entitlements; they expressly permit the unmodified harness via ACP wrappers, as a tool/subagent from another harness, or in headless mode. Never read its keyring or token files.

## 2. Legitimate "bring your own subscription" patterns

| Pattern | How it works | Suitable for | Limits and red lines |
| --- | --- | --- | --- |
| **OpenAI SIWC (open-source/local)** | Dynamic OAuth registration, loopback PKCE, token validation/refresh; `/v1/responses` with `store:false`, `stream:true`. | Local open-source agent; optional Plus/Pro sign-in. | Preview; Responses only; reduced fields/tools; OSS/local unless partner-approved; show plan usage + link; never `backend-api`. |
| **Codex CLI/SDK, user's login** | User signs in to official Codex locally; app invokes `codex exec`/SDK. | Local user-controlled automation. | Never read `~/.codex/auth.json`; app-server auth barred for commercial/hosted use; prefer SIWC. |
| **Claude Code CLI backend** | User signs in to official Claude Code; app runs unmodified `claude -p`. | Local Pro/Max/Ultra agent. | Unmodified binary, auth intact; no paying/reselling/intermediating; individual use; never inspect `~/.claude`. |
| **Antigravity CLI backend** | User signs in to `agy`; app calls unmodified `agy -p`/ACP. | Local Google AI Pro/Ultra agent. | No token reuse, raw proxying, pooling, or resale; no keyring reads; consumer data may train Google. |
| **LiteLLM subscription pass-through** | Proxy fronts unmodified Codex CLI/Claude Code; client keeps login, sends virtual key. | Teams wanting gateway logs/budgets. | Bound by provider terms; not a subscription-to-API converter. |

**Never** accept pasted cookies/bearer tokens, scrape browser profiles, parse credential stores, pool subscriptions, hide plan usage, or strip CLI auth. These violate terms and turn the app into a credential harvester.

## 3. OpenAI-compatible provider landscape

All rows stream via SSE; tool support is model-dependent unless noted.

| Provider | Auth / key env | Base URL | Protocol and tools | Key quirks |
| --- | --- | --- | --- | --- |
| **OpenAI API** | `OPENAI_API_KEY` | `https://api.openai.com/v1` | Responses + Chat; tools | GPT-6 Astra/6.1 Sol require **Responses** for tool calling; preserve reasoning items with tool outputs. |
| **OpenAI SIWC** | OAuth plan allowance | `https://api.openai.com/v1` | Responses only; namespaced tools | `store:false`, `stream:true`; no temperature/top_p/max_output_tokens/previous_response_id; hosted tools mostly unsupported. |
| **Anthropic API** | `ANTHROPIC_API_KEY` | Native `https://api.anthropic.com/v1`; compat `https://api.anthropic.com/v1/` | Native Messages; compat Chat | Compat: no Responses; ignores `strict`/`reasoning_effort`; only strict `json_schema`; no prompt caching; newer models reject temperature <1 or top_p != 0.99. |
| **Google Gemini API** | `GEMINI_API_KEY` | `https://generativelanguage.googleapis.com/v1beta/openai/` | Chat; tools, structured output | Beta; unsupported params ignored; no Responses; free tier trains on data. |
| **OpenRouter** | `OPENROUTER_API_KEY` | `https://openrouter.ai/api/v1` | Responses + Chat; tools normalized | `vendor/model` slugs; per-model tools; unsupported params ignored; provider fallback; `usage.cost`; streaming usage chunk repeats finish_reason. |
| **Azure OpenAI** | `AZURE_OPENAI_API_KEY` or Entra ID | `https://{resource}.openai.azure.com/openai/v1/` | OpenAI SDK v1; Responses/Chat; tools | `model` is the **deployment name**; regional quotas/data residency. |
| **Together** | `TOGETHER_API_KEY` | `https://api.together.ai/v1` | Chat + Responses; tools, structured output | Namespaced IDs; reasoning arrives as `reasoning_content` or `reasoning`, echo it back; usage shapes vary; no Assistants/Batches/Files; `store`/`metadata` ignored. |
| **Groq** | `GROQ_API_KEY` | `https://api.groq.com/openai/v1` | Chat + Responses; tools on all hosted models | Structured outputs conflict with tools/streaming; strict only select models; logprobs/logit_bias/`messages[].name` 400; `n`=1; temperature 0 becomes `1e-8`. |
| **Fireworks** | `FIREWORKS_API_KEY` | `https://api.fireworks.ai/inference/v1` | Chat; tools, structured output | IDs `accounts/fireworks/models/...`; tool_choice auto/none/required/named; streaming tool args incremental; internal `$ref` only; parallel tools model-dependent. |
| **DeepSeek** | `DEEPSEEK_API_KEY` | `https://api.deepseek.com` (`/anthropic` also) | Chat; tools, JSON, caching | Models `deepseek-flash`, `deepseek-v4-pro`; thinking on by default; with `tools`, echo every prior `reasoning_content` or 400; temperature/penalties ignored in thinking. |
| **Mistral** | `MISTRAL_API_KEY` | `https://api.mistral.ai/v1` | Chat + Responses; tools, structured output | Forced-any is `tool_choice:"any"` (not `"required"`); `parallel_tool_calls`; reasoning models. |
| **xAI (Grok)** | `XAI_API_KEY` | `https://api.grok.com/v1` | Responses recommended; Chat deprecated; tools | Streamed function call arrives whole in one chunk; tool_choice shape differs by API; schema root must be object/union; max 1,000 tools. |

| Local/gateway | Auth | Base URL | Protocol and tools | Key quirks |
| --- | --- | --- | --- | --- |
| **Ollama** | None locally; cloud `OLLAMA_API_KEY` | `http://localhost:11434/v1/` | Chat + stateless Responses; tools, JSON | No `tool_choice`, image URL, logprobs, `n`, or `user`; context via Modelfile `num_ctx`; no stateful Responses. |
| **LM Studio** | Off by default; optional Bearer tokens | `http://localhost:1234/v1` | Chat + Responses; tools, JSON schema | Native vs generic tool parsing is model-dependent; context from loaded model. |
| **llama.cpp server** | Optional `--api-key` | `http://127.0.0.1:<port>/v1` | Chat + Responses; tools, JSON schema | Tools need `--jinja` + tool-aware template; parallel tools off unless `parallel_tool_calls:true`; `finish_reason` may be `"tool"`; bind localhost. |
| **vLLM** | Optional `--api-key` | `http://localhost:8000/v1` | Chat, Responses, Anthropic Messages | Tools need `--enable-auto-tool-choice --tool-call-parser`; reasoning needs `--reasoning-parser`, field `reasoning`; strict tools supported. |
| **LiteLLM proxy** | Virtual keys | `http://localhost:4000/v1` | OpenAI-style Chat/Responses, adapter-dependent; fallbacks, budgets, logs | Parity varies by adapter; use `drop_params` and capability flags; subscription pass-through exists, but not for resale/proxying. |

**Cross-cutting:** "compatible" usually means Chat Completions, not Responses; strict tool schemas are rare; reasoning fields/replay rules differ; strict `json_schema`, best-effort, and `json_object` differ; context/caching are not portable; reasoning tokens often bill as output. Validate arguments and compute cost from usage plus a local price table.

## 4. Recommended architecture

1. **Provider-neutral core.** Core owns the tool loop, tshark schemas, approvals, compaction, and audit. Adapters implement `generate_turn` over `responses`, `chat_completions`, or `anthropic_messages`, normalizing deltas, tool calls, usage, and terminal status. Keep a stable prompt prefix, few initial tools, compact old output; never assume prompt caching.
2. **API keys first; gateways only when justified.** Env vars resolve from the OS keychain; never log secrets. Desktop uses user keys; org keys sit server-side. Teams may add LiteLLM (virtual keys, budgets, fallbacks, logs) or OpenRouter (breadth, fallback); gateways enforce data-class rules and avoid logging packet contents.
3. **OAuth/CLI are opt-ins.** SIWC only for OSS/local apps meeting preview/UI rules. Claude Code and Antigravity CLI run as unmodified official binaries users installed and signed in to, with documented flags, locked cwd, timeouts, and permission allowlists; never read credential files. Use SIWC for Codex, not app-server auth.
4. **Classify data first.** `public < internal < confidential < local_only`. Confidential captures go local or to an approved paid enterprise deployment (no training, acceptable retention); `local_only` hard-blocks cloud and works offline. Pre-process locally with tshark (expert info, conversations, DNS/HTTP/TLS metadata, fields), redact payloads/credentials, send minimal evidence; no raw pcaps to free tiers.
5. **Route by role and budget.** Cheap tool model for extraction/triage/summaries; strong reasoning/tool model for planning; mid-tier/planner for reports; best local tool model for confidential. Fallback only within allowed data class. Retry 429/5xx/timeouts with jitter, not 400 schema/auth. Enforce turn/tool/time/token/USD caps. Treat SIWC output as provisional until `response.completed`.

## 5. Config schema and example

A profile records identity (`id`, `provider`, `mode`: `api_key|oauth_plan|agent_cli|local`), transport (`protocol`, `base_url`, `api_key_env`), `model`, `capabilities` (`tools`, `parallel_tools`, `streaming`, `structured`, `reasoning`, `vision`, `caching`), `limits` (`context_window`, `max_output_tokens`, `timeout_s`), `cost` (`billing`, per-million input/cached/output prices, checked date), `privacy` (`data_class`, `trains_on_data`), and `quirks`. Routes map roles to primary/fallback profiles. A LiteLLM profile is just another `api_key` profile pointing at `http://localhost:4000/v1` with a gateway model alias.

```yaml
version: 1
defaults: &cloud
  mode: api_key
  capabilities: {tools: true, streaming: true, structured: json_schema}
  limits: {context_window: 128000, max_output_tokens: 16000, timeout_s: 120}
  cost: {billing: metered, currency: USD, pricing_checked: "2026-12-18"}
  privacy: {data_class: internal, trains_on_data: false}

profiles:
  openai_api:
    <<: *cloud
    provider: openai
    protocol: responses
    base_url: https://api.openai.com/v1
    api_key_env: OPENAI_API_KEY
    model: ${OPENAI_MODEL}          # pin an org-available model
    limits: {context_window: 200000, max_output_tokens: 16000, timeout_s: 120}
    quirks: {frontier_tools_require_responses: true}
  openai_siwc_plan:
    provider: openai_siwc
    mode: oauth_plan               # OSS/local app unless partner-approved
    protocol: responses
    base_url: https://api.openai.com/v1
    model: ${OPENAI_PLAN_MODEL}
    capabilities: {tools: true, streaming: true, structured: none}
    limits: {context_window: 128000, max_output_tokens: 16000, timeout_s: 180}
    cost: {billing: plan_allowance}
    privacy: {data_class: internal, trains_on_data: false}
    quirks: {store: false, stream: true, omit_fields: [temperature, top_p, max_output_tokens, previous_response_id]}
  anthropic_api:
    <<: *cloud
    provider: anthropic
    protocol: anthropic_messages   # native; avoid OpenAI compat layer
    base_url: https://api.anthropic.com/v1
    api_key_env: ANTHROPIC_API_KEY
    model: ${ANTHROPIC_MODEL}
    quirks: {reasoning_field: thinking}
  gemini_api:
    <<: *cloud
    provider: gemini
    protocol: chat_completions
    base_url: https://generativelanguage.googleapis.com/v1beta/openai/
    api_key_env: GEMINI_API_KEY
    model: ${GEMINI_MODEL}
    privacy: {data_class: internal, trains_on_data: false}  # paid tier only
    quirks: {drop_params: [frequency_penalty, presence_penalty]}
  ollama_local:
    provider: ollama
    mode: local
    protocol: chat_completions
    base_url: http://127.0.0.1:11434/v1/
    api_key_env: null
    model: "qwen3:8b"              # replace with evaluated tool model
    capabilities: {tools: true, streaming: true, structured: json_schema}
    limits: {context_window: 8192, max_output_tokens: 4096, timeout_s: 300}
    cost: {billing: free_local}
    privacy: {data_class: local_only, trains_on_data: false}
    quirks: {tool_choice: unsupported, image_urls: unsupported, num_ctx: 8192}
routes:
  summarize: {primary: gemini_api, fallbacks: [ollama_local], max_data_class: internal}
  plan: {primary: openai_api, fallbacks: [anthropic_api], max_data_class: internal, max_tool_calls: 20, budget_usd_per_run: 1.50}
  confidential: {primary: ollama_local, max_data_class: local_only, require_local_only: true}

agent_backends:                    # opt-in; unmodified official binaries only
  claude_code_cli: {enabled: false, binary: claude, invocation: ["-p", "--output-format", "json"], auth: user_owned_login}
  antigravity_cli: {enabled: false, binary: agy, invocation: ["-p", "--output-format", "json"], auth: user_owned_login}
```

## 6. Compatibility checklist and test suite

| Area | Test | Pass condition |
| --- | --- | --- |
| Config | Validate profiles, key resolution, model discovery. | Clear missing-key errors; Azure deployment/namespaced IDs work; no secrets logged. |
| Streaming | Multi-paragraph, streamed tool call, dropped stream, error event. | Deltas render; tool args accumulate by index; only terminal success completes; partial marked incomplete. |
| Tools | Required/parallel/named calls, malformed JSON, unknown tool, tool error, choice mapping. | Valid calls run once; bad args repaired/rejected; errors returned; required/any mapping correct; caps hold. |
| Reasoning | DeepSeek + tools, Together, vLLM, OpenAI reasoning items. | Required state echoed; no 400 after tool results; reasoning not shown as answer. |
| Structured output | Strict `json_schema`, `json_object`, unsupported. | Schema validated; fallback works; Groq/Anthropic conflicts honored. |
| Context/cost | Near-limit prompt, huge tool result, long session; cached/reasoning usage. | Compaction before 400/413; profile context used; cost ledger matches usage. |
| Errors | 400/401/403/404/413/429/5xx/timeout. | Classified; transient retried with jitter; credit/quota exhaustion surfaced. |
| SIWC | PKCE/state/nonce, refresh/revoke, scopes, omitted fields, mid-stream limit. | Owner-only tokens; `store:false`, `stream:true`; limit offers usage link; no `backend-api`. |
| Local-only | Confidential route, network blocked, no cloud keys. | Local responds; zero cloud calls; redaction precedes prompt; no cloud fallback. |
| CLI/gateway | Official binary/version, headless timeout/permissions/kill tree; gateway 429 fallback. | Unmodified, no credential reads; fallback stays in data class; logs exclude payloads. |

## Sources (official, checked 2026-12-18)

**OpenAI:** https://help.openai.com/en/articles/9039756-managing-billing-for-chatgpt-and-the-api-platform · https://help.openai.com/en/articles/20001626-api-credits-benefit-for-eligible-chatgpt-subscriptions · https://developers.openai.com/codex/auth · https://developers.openai.com/codex/pricing · https://developers.openai.com/codex/app-server · https://developers.openai.com/siwc/token-sharing-open-source · https://developers.openai.com/siwc/token-sharing-open-source/sign-in · https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations · https://developers.openai.com/api/docs/guides/function-calling

**Anthropic:** https://support.claude.com/en/articles/9876003-why-is-claude-api-usage-billed-separately-from-my-paid-claude-plan · https://support.claude.com/en/articles/11145838-use-claude-code-with-your-pro-max-or-ultra-plan · https://support.claude.com/en/articles/17154008-monthly-api-credits-for-max-ultra-and-team-plans · https://code.claude.com/docs/en/legal-and-compliance · https://www.anthropic.com/legal/consumer-terms · https://platform.claude.com/docs/en/cli-sdks-libraries/libraries/openai-sdk · https://support.claude.com/en/articles/18467110

**Google:** https://ai.google.dev/gemini-api/docs/openai · https://ai.google.dev/gemini-api/docs/pricing · https://ai.google.dev/gemini-api/terms · https://support.google.com/googleone/answer/14534406 · https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli · https://github.com/google-gemini/gemini-cli · https://antigravity.google/docs/cli/authentication · https://antigravity.google/docs/cli/headless · https://antigravity.google/terms

**Providers:** https://openrouter.ai/docs/quickstart · https://openrouter.ai/docs/api-reference/overview · https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/switching-endpoints · https://docs.together.ai/docs/inference/openai-compatibility · https://console.groq.com/docs/openai · https://console.groq.com/docs/tool-use/overview · https://console.groq.com/docs/structured-outputs · https://docs.fireworks.ai/guides/function-calling · https://api-docs.deepseek.com/ · https://api-docs.deepseek.com/guides/thinking_mode · https://docs.mistral.ai/inference/quickstarts/send-your-first-request · https://docs.mistral.ai/inference/conversations/function-calling · https://docs.x.ai/docs/guides/chat-completions · https://docs.x.ai/docs/guides/function-calling · https://docs.ollama.com/api/openai-compatibility · https://lmstudio.ai/docs/developer/openai-compat · https://lmstudio.ai/docs/developer/core/authentication · https://lmstudio.ai/docs/developer/openai-compat/tools · https://github.com/ggml-org/llama.cpp/blob/master/docs/function-calling.md · https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md · https://docs.vllm.ai/en/latest/serving/online_serving/ · https://docs.vllm.ai/en/latest/features/tool_calling.html · https://docs.vllm.ai/en/latest/features/reasoning_outputs.html · https://docs.litellm.ai/docs/proxy/quick_start · https://docs.litellm.ai/docs/subscriptions
