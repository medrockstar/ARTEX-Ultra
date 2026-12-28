# Connecting any AI provider to ARTEX

ARTEX talks to any LLM through profiles. There is no code to write: if the
provider exposes an OpenAI-compatible, Anthropic-compatible, or OpenAI
Responses API, you configure it from the UI (System → LLM) or the API.

## Supported formats

| Format | Typical providers | Auth header |
|--------|-------------------|-------------|
| `openai` | OpenAI, OmniRoute, LiteLLM, Ollama, LM Studio, vLLM, LocalAI, most routers/proxies | `Authorization: Bearer <key>` |
| `anthropic` | Anthropic, DeepSeek (Anthropic path), Bedrock-compatible gateways | `x-api-key` + `anthropic-version` |
| `openai-responses` | OpenAI Responses API (`/v1/responses`) | `Authorization: Bearer <key>` |

## Steps (UI)

1. Open **System → LLM** and click **New profile**.
2. Pick the **format**, fill **base URL** (e.g. `http://127.0.0.1:11434/v1`
   for a local Ollama), **model id**, and **API key** (leave empty for
   keyless local gateways).
3. Optional: click **Detect models** — ARTEX calls the provider's model list
   endpoint with the key you typed and offers the results in a picker.
4. Click **Test connection** — a one-shot completion proves the key, model and
   reachability (latency and reply are shown in the toast).
5. Save, then **Activate** the profile. Activation hot-applies: the engine
   rebuilds its provider chain without a restart.

### Local gateway discovery

The same dialog lists known local gateways (Ollama, LM Studio, LiteLLM,
llama.cpp, Jan, KoboldCpp, …) and probes their loopback endpoints. A detected
gateway can be turned into a profile in one click. ARTEX only probes the
well-known loopback ports from its catalog — it never scans arbitrary ports
and never sends API keys during discovery.

## Steps (API)

```bash
# Create a profile
curl -X POST http://localhost:8787/api/llm/profiles \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name": "my-ollama",
    "format": "openai",
    "base_url": "http://127.0.0.1:11434/v1",
    "model": "qwen2.5:14b",
    "streaming": true
  }'

# Activate it (is_default=true)
curl -X POST http://localhost:8787/api/llm/profiles/active \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"id": <profile_id>}'

# Detect models before creating the profile (form input, no profile needed)
curl -X POST http://localhost:8787/api/llm/models \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"provider": "openai", "base_url": "http://127.0.0.1:11434/v1", "api_key": "x"}'
```

## Failover and pinning

- **Priority**: profiles with a higher `priority` are tried first in the
  failover chain; the active profile always leads.
- **pool_exclude**: `true` removes a profile from the failover chain while it
  remains usable when explicitly pinned.
```bash
# Pin a failover chain to a task (higher-priority profiles first)
curl -X PUT http://localhost:8787/api/tasks/<task_id>/llm \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"llm_profile_ids": [<profile_id>], "active_llm_profile_id": <profile_id>}'
```

Per-task pinning: tasks (and orchestration `spawn_task` subtasks) pin profile
ids via that endpoint; resolution order is subtask profile → parent task
profile → global active profile.

## Tuning knobs (per profile)

| Field | Meaning |
|-------|---------|
| `rate_per_second` / `rate_per_minute` | Rate limit applied to this provider |
| `context_window_k` | Context size in Ki tokens (drives compaction thresholds) |
| `max_tokens` | Output cap sent with each request; `0` = server default |
| `max_tokens_field` | For `openai` only: `max_completion_tokens` for o-series/GPT-5 |
| `thinking_type` / `reasoning_effort` | Thinking toggle and strength where supported |
| `retry_*_attempts` / `retry_*_interval_ms` | Per-layer retry overrides (connect / empty / stream) |
| `session_header_key` | Custom header carrying the session id (prompt-cache sticky routing) |
| `proxy` | HTTP(S) proxy for this provider's traffic |

## Adding a provider that is NOT in any list

If it speaks OpenAI Chat Completions (`POST {base_url}/chat/completions`),
Anthropic Messages, or OpenAI Responses, it just works — create a profile with
the matching format. Nothing to rebuild, nothing to restart: profile changes
hot-apply to the engine (`invalidateProfileAgents` + `reapplyActiveProfile`).

Only a truly alien protocol would need code — in that case, put a tiny
OpenAI-compatible translation proxy in front of it (LiteLLM does this for
hundreds of backends) and connect to the proxy.
