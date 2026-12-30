# API Support by Provider

This document describes the OpenAI-compatible API endpoints supported by each provider, their E2EE protocols, and the field-level encryption coverage when E2EE is active.

SSE data fields pass through the same encryption policy checks with or without
one space after `data:`. Streaming relay, reassembly, and standalone verification
share the parser, including LF, CRLF, CR, and an initial UTF-8 byte-order mark.
NEAR and EHBP completion markers use the same parsing rules; trailing data
still fails.

## Endpoint Surface

TEE Proof (teep) exposes two endpoint categories:

1. OpenAI-compatible API endpoints for inference and model discovery.
2. Operational endpoints for health checks, dashboard/status streaming, Prometheus metrics, and attestation status.

### OpenAI-Compatible API Endpoints

These are the OpenAI-style endpoints that clients use for inference:

| Endpoint | Method | Description |
|---|---|---|
| `/v1/chat/completions` | POST | Chat completions (streaming and non-streaming) |
| `/v1/completions` | POST | Text completions (NearDirect) |
| `/v1/responses` | POST | Responses API (streaming and non-streaming) |
| `/v1/embeddings` | POST | Text embeddings |
| `/v1/audio/transcriptions` | POST | Audio transcription (multipart) |
| `/v1/audio/speech` | POST | Text-to-speech |
| `/v1/images/generations` | POST | Image generation |
| `/v1/rerank` | POST | Document reranking |
| `/v1/score` | POST | Text similarity scoring |
| `/v1/images/edits` | POST | Image edits (multipart) |
| `/v1/privacy/classify` | POST | PII span classification |
| `/v1/privacy/redact` | POST | PII redaction |
| `/v1/models` | GET | List available models |

`/v1/models` is a proxy-aggregated endpoint that returns the combined model list from all configured providers. Each model's `id` is rewritten to `provider:upstreamID` (for example `venice:e2ee-glm-5-3-flash` or `neardirect:Qwen/Qwen3-VL-30B-A3B-Instruct`) so clients can route requests to the target provider. NanoGPT lists only its TEE models (IDs starting with `TEE/`), because its other models serve no attestation. `/v1/models` is omitted from the per-provider matrices below because it is handled by the proxy and carries no sensitive request body.

Teep adds a `teep` member to each model (replacing any `teep` member returned by the provider) without sending extra upstream requests. The member reports the running provider's `e2ee_enabled` setting plus the endpoints that E2EE covers (`e2ee_covers`) and refuses (`e2ee_does_not_cover`), applying [sealed chat selections](#nearcloud-sealed-chat) per model.

With E2EE enabled, teep refuses any endpoint in `e2ee_does_not_cover` (see [Why teep refused my request](#why-teep-refused-my-request)). With E2EE disabled, both lists are empty because teep refuses no endpoint for E2EE coverage. Coverage describes proxy E2EE rules and does not establish which endpoints an upstream model serves. For NearDirect with E2EE enabled:

```json
{"id": "neardirect:z-ai/glm-5.3-flash", "object": "model", "...": "...",
 "teep": {"e2ee_enabled": true,
   "e2ee_covers": ["/v1/chat/completions", "/v1/completions", "/v1/embeddings", "/v1/images/generations", "/v1/rerank", "/v1/score"],
   "e2ee_does_not_cover": ["/v1/responses", "/v1/images/edits", "/v1/audio/transcriptions", "/v1/privacy/classify", "/v1/privacy/redact"]}}
```

### Operational Status, Monitoring, and Teep-Specific Endpoints

These are teep runtime/observability endpoints, not OpenAI-compatible inference APIs:

| Endpoint | Method | Type | Description |
|---|---|---|---|
| `/` | GET | Dashboard page | Live HTML status dashboard |
| `/health` | GET | Health API | JSON process health snapshot |
| `/events` | GET | Dashboard status API | Server-Sent Events stream for live dashboard updates |
| `/metrics` | GET | Prometheus API | Prometheus text-format counters |
| `/v1/tee/report` | GET | Teep status API | Cached attestation report (`provider` and `model` required; optional `authority` selects an exact cached TLS scope; see [report selection](transport/README.md#cached-report-selection)) |

Operational endpoints support local monitoring and process supervision. Monitoring and metadata routes (`/`, `/health`, `/events`, `/metrics`, `/v1/`, `/v1/models`, `/v1/tee/report`, `/explore`, `/explore/attest`) do not require the optional local API key (`api_key`, `api_key_env`, or `TEEP_API_KEY`), which protects `/v1/*` inference `POST` endpoints and `POST /explore/infer` via `Authorization: Bearer <key>`.

Built-in cross-origin protection (`http.CrossOriginProtection`) is always enabled and rejects cross-site browser state-changing requests (including `POST /explore/attest` and `/v1/*` `POST` routes) with HTTP `403 Forbidden`, while allowing same-origin `/explore` requests, `GET` routes, and non-browser clients. When `allowed_hosts` or `TEEP_ALLOWED_HOSTS` is configured, `Host` header checks apply to every route to block DNS rebinding. `teep serve` warns at startup if neither option is configured on loopback, or if either option is missing on a non-loopback `TEEP_LISTEN_ADDR` (see [Local Access Controls](../README_ADVANCED.md#local-access-controls)).

Not all providers support all endpoints. If a provider has no path configured for an endpoint, the proxy returns HTTP 400 with an error indicating that the named provider does not support the requested endpoint (for example, `provider "venice" does not support embeddings`).

The dashboard and `/events` use the token count and duration from the
same stream to calculate tokens per second for each model, even when
several requests finish at the same time.

### JSON routing fields

Teep reads `model`, `stream` and `prompt_cache_key` before selecting a
provider. Use these exact spellings. Teep rejects duplicate JSON members,
case variants of routing fields and null routing values with HTTP 400
before attestation. Endpoint extensions can use other field names.

### Multipart routing fields

Audio transcription and image edits require one `Content-Type` header and one
`model` text field in a complete `multipart/form-data` request. Route selection
and model rewriting share one strict parser:

- Require one plain `boundary` parameter (at most 70 bytes) and one plain
  `name` parameter per part, rejecting repeated declarations even when values
  match.
- Reject duplicate `model` fields, case variants, model file parts, and
  `Content-Transfer-Encoding` before route selection.
- Reject RFC 2231 extended `boundary*` and `name*` parameters (even after
  Unicode whitespace), and treat any `filename` or `filename*` parameter as a
  file part even when empty or undecodable.
- Ignore parameter-like text inside quoted values, and allow multiple file
  parts with the same file field name.

### Encrypted chat choices

Encrypted chat requests and responses enforce single-choice and strict
field-name checks across protocols:

- **Request rules (Venice, NearCloud, NearDirect):** Omit `n` or set it to the
  integer `1`; teep rejects other values before attestation. Teep also rejects
  case variants of protected field names and their containers (including nested
  function arguments) before rewriting or encryption, while keeping names
  inside content and tool parameter schemas untouched.
- **Response rules (field encryption and ACI v2):** The relay and standalone
  probe accept at most one choice per event with index `0` or omitted (usage
  events may carry an empty choice list). Teep counts choices before decoding
  entries so an invalid entry cannot hide a second choice, rejecting extra
  choices or non-zero indexes before releasing the event (and failing buffered
  responses as a whole).
- **Protocol variations:** ACI v2.1 authenticates the choice index and requires
  it to remain constant. In sealed v4 chat, an invalid choice inside an
  authenticated reply is a schema failure. Text completions and image
  generation are exempt from the single-choice rule.

For field encryption, the relay and standalone probe run the same strict
per-event validator before delivery or confirmation. Protected field names
must match exactly (including nested tool arguments and NEAR log-probability
tokens and bytes), and a separate metadata error never excuses a plaintext
protected field. Venice v1 leaves log probabilities unverified.

### Response checks

In `/events`, each entry in `models` can include `exchange_checks`, recording
`passed`, `allowed_failures`, and `enforced_failures` counters since startup
without request identifiers. The dashboard retains failure counts even after a
cached report expires or is removed, and a missing result never implies
success.

An allowed failure records policy enforcement status and never permits teep to
release a response that fails authentication. See [response handling](transport/README.md)
and the [forwarded request gap](attestation_gaps/aci_gateway.md#changes-to-the-forwarded-request).

### Chat Completions Reasoning Diagnostics and Repairs

For `/v1/chat/completions`, teep inspects OpenAI-compatible `messages[]` metadata for reasoning-field preservation before forwarding the request upstream. This applies across providers. The inspection is limited to structured metadata: roles, message counts, reasoning field presence, reasoning string lengths, tool-call/tool-result shape, and known chat-template control flags. Teep does not log message text, tool arguments, or reasoning text.

Teep recognizes both assistant reasoning field names commonly used by providers and agent frameworks:

| Field | Location | Notes |
|---|---|---|
| `reasoning_content` | `messages[].reasoning_content` | Common OpenAI-compatible reasoning field |
| `reasoning` | `messages[].reasoning` | Used by some providers and compatibility layers |

When debug logging is enabled, teep emits `chat request metadata` with role sequence, reasoning-field indexes, reasoning lengths, tool counts, and relevant `chat_template_kwargs` booleans. Diagnostic INFO/WARN logs are rate-limited to once per hour per category and include `reasoning_diagnostics_issue` plus `reasoning_diagnostics_rate_limit`.

Teep emits the following reasoning diagnostics:

| Case | Level | Meaning |
|---|---|---|
| Prior assistant messages before the latest user message have no reasoning field | INFO | An agent framework may be stripping historical reasoning fields. This is especially risky for coding agents that depend on prior chain-of-thought summaries or hidden reasoning continuity |
| Prior assistant messages preserve reasoning, but a known model family would ignore it without a model-specific chat-template flag | WARN | The API request kept the reasoning fields, but the model template may clear or drop them before inference |
| At least two assistant tool-call messages or at least two visible assistant messages after the latest user message have no reasoning field | WARN | Reasoning may be getting stripped during a multi-step assistant loop. A single direct answer, refusal, or initial tool call without reasoning does not trigger this warning |
| The final message is `user`, the immediately previous message is `tool`, and an assistant tool-call message with no visible answer appears since the previous user | WARN when reasoning is missing, or when preserved reasoning is still at risk | A framework may have appended a reminder/addendum user message after tool output. If the assistant tool-call message has no reasoning, teep warns because the request is malformed in both ways: current-turn reasoning has been stripped and the trailing user shape may cause the model to lose reasoning or tool-result context. If the assistant tool-call message has reasoning, teep warns only when the known model/template preservation flag is not effective, or when teep repaired the request by injecting that flag. When preservation is already effective, the WARN is suppressed; debug `chat request metadata` still shows the trailing-user shape |
| Reasoning metadata cannot be parsed or fully classified | WARN | Teep could not determine the reasoning state reliably enough for one or more diagnostics |

For known model families, teep can repair the two model-template preservation hazards before inference by injecting an explicit `chat_template_kwargs` flag. Detection is intentionally provider-agnostic: teep checks the routed model name and upstream model name for `glm`, `kimi`, or `deepseek`, case-insensitively.

| Model family match | Repair flag injected when needed | Purpose |
|---|---|---|
| `glm` | `chat_template_kwargs.clear_thinking=false` | Preserve prior/current reasoning across turns instead of clearing thinking state |
| `kimi` | `chat_template_kwargs.preserve_thinking=true` | Preserve thinking fields across turns |
| `deepseek` | `chat_template_kwargs.drop_thinking=false` | Prevent DeepSeek templates from dropping prior thinking fields |

Repairs are applied only when the request already contains reasoning fields and teep detects either preserved prior-turn reasoning or the trailing-user-after-tool hazard. Existing explicit boolean settings are honored. Null or incorrectly typed values are treated as ineffective and may be replaced by the repair value. If a repair is applied, the WARN message says that teep repaired the issue by providing the model-specific preserved-thinking flag, and includes `model_reasoning_preservation_family`, `model_reasoning_preservation_flag`, and `reasoning_preservation_repair_reasons`.

These diagnostics and repairs are request-normalization behavior. They do not weaken attestation, routing, E2EE, or fail-closed provider validation. For E2EE providers, the repaired request body is encrypted after normalization, so the injected chat-template flag is protected by the provider's normal E2EE mode.

## Endpoint Support Matrix

These matrices show default coverage. [NearCloud sealed chat](#nearcloud-sealed-chat) restricts selected models to chat completions.

| Endpoint | NearDirect | NearCloud | Chutes | Venice | Phala Cloud | NanoGPT | Tinfoil Cloud | Tinfoil Direct |
|---|---|---|---|---|---|---|---|---|
| Chat completions | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| Responses | Yes | Yes | — | — | — | — | Yes | Yes |
| Embeddings | Yes | Yes | Yes | — | Yes | — | Yes | Yes |
| Audio transcriptions | Yes | Yes | — | — | — | — | Yes | Yes |
| Text-to-speech | — | — | — | — | — | — | Yes | Yes |
| Image generation | Yes | Yes | — | — | — | — | — | — |
| Reranking | Yes | Yes | — | — | — | — | — | — |
| Score | Yes | Yes | — | — | — | — | — | — |
| Completions | Yes | — | — | — | — | — | — | — |
| Image edits | Yes | Yes | — | — | — | — | — | — |
| Privacy classify and redact | Yes | Yes | — | — | — | — | — | — |

**—** = Not implemented. Provider returns HTTP 400.

With E2EE enabled, an endpoint outside the provider's E2EE coverage is refused. See the E2EE support matrix and [why teep refused my request](#why-teep-refused-my-request).

## E2EE Support Matrix

| Endpoint | NearDirect | NearCloud | Chutes | Venice | Phala Cloud | NanoGPT | Tinfoil Cloud | Tinfoil Direct |
|---|---|---|---|---|---|---|---|---|
| Chat completions | Encrypted | Encrypted | Encrypted | Encrypted | Encrypted (canonical keysets only) | Encrypted (ACI/1 models) | Encrypted | Encrypted |
| Responses | Refused when E2EE is enabled | Refused when E2EE is enabled | — | — | — | — | Encrypted | Encrypted |
| Embeddings | Encrypted | Encrypted | Encrypted | — | Refused when E2EE is enabled | — | Encrypted | Encrypted |
| Audio transcriptions | Refused when E2EE is enabled | Refused when E2EE is enabled | — | — | — | — | Refused when E2EE is enabled | Refused when E2EE is enabled |
| Image edits | Refused when E2EE is enabled | Refused when E2EE is enabled | — | — | — | — | — | — |
| Privacy classify and redact | Refused when E2EE is enabled | Refused when E2EE is enabled | — | — | — | — | — | — |
| Text-to-speech | — | — | — | — | — | — | Encrypted | Encrypted |
| Image generation | Encrypted | Encrypted | — | — | — | — | — | — |
| Reranking | Encrypted | Encrypted | — | — | — | — | — | — |
| Score | Request encrypted; response plaintext (pinned) | Request encrypted; response plaintext (pinned) | — | — | — | — | — | — |
| Completions | Encrypted | — | — | — | — | — | — | — |

- **Encrypted:** E2EE is applied to request and response fields.
- **Refused when E2EE is enabled:** The provider's E2EE does not cover the endpoint, so teep returns HTTP 403 (`e2ee_not_covered`) and sends nothing while `e2ee = true`. With `e2ee = false`, teep forwards the request over attested pinned TLS for providers with TLS binding.
- **Request encrypted; response plaintext (pinned):** Request fields are encrypted end-to-end, while upstream currently returns `data[].score` in plaintext (a known upstream NearAI limitation; a top-level `score` must still be encrypted). Responses transit over pinned TLS to attested TEEs.
- **Encrypted (canonical keysets only):** [Phala Cloud](providers/phalacloud/phalacloud_support.md#tls-and-e2ee) requires v2.1 when the authenticated keyset advertises it and refuses unknown suites before sending.
- **Encrypted (ACI/1 models):** E2EE v2 encrypts request and response content fields on ACI/1 models; other attestation formats fail closed while `e2ee = true`.
- **—:** Endpoint not available for this provider.

## Why teep refused my request

With E2EE enabled, an endpoint outside the provider's E2EE coverage is refused.
Teep sends nothing and answers HTTP 403 with an error of type
`e2ee_not_covered` that names the provider and the endpoint:

```json
{"error": {"type": "e2ee_not_covered", "provider": "<name>", "endpoint": "/v1/audio/transcriptions",
  "message": "teep did not send this request. E2EE is enabled for provider <name>, and its end-to-end encryption does not cover /v1/audio/transcriptions. ..."}}
```

For a [sealed chat](#nearcloud-sealed-chat) model, remove its v4 selection
first (omitting `near_v4_models` if empty) because v3 defaults may cover the
endpoint. To send an uncovered endpoint without E2EE, set `e2ee = false` for
the provider and add `e2ee_usable` to its `allow_fail` list if enforced.

Without E2EE, requests use TLS only — bound to hardware attestation for
NearDirect, NearCloud, Phala Cloud, and Tinfoil, and standard WebPKI TLS for
Venice, NanoGPT, and Chutes. Each refusal logs one warning naming the provider
and endpoint, and the dashboard tracks refusal counts alongside each provider's
E2EE coverage.

## Provider Details

**Teep E2EE Headers:** Teep sets `X-Encryption-Version: 3` and `X-Encrypt-All-Fields: true` by default for NearDirect and NearCloud E2EE. These enable full-field encryption of all sensitive request and response fields. The encryption coverage documented below reflects teep's behavior with these headers.

### NearAI Shared E2EE Behavior

By default NearDirect and NearCloud use the NearAI field-encryption protocol with Ed25519/X25519 ECDH + XChaCha20-Poly1305 with `X-Encrypt-All-Fields: true` on supported endpoints. In both providers, teep encrypts the sensitive fields listed below and leaves structural or numeric metadata plaintext.

**Reply-key binding (E2EE version 3):** The model backend encrypts each response field to the client public key in `X-Client-Pub-Key`. Version 3 binds that key to the request:

- The associated data of each encrypted request field holds the key and the name of the field: `nearai-e2ee-request-v3`, the suite byte 2 (Ed25519), the 32-byte key, a zero byte and the field label, such as `messages[].content` (`NearRequestAAD` in `internal/e2ee/nearcloud.go`). The labels are the ones that inference-proxy passes for each field ([`request_aad` and `decrypt_string_for_field` in inference-proxy `71ab6d13`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption.rs#L104-L118)).
- The backend decrypts each field with the key that it receives. If the NearCloud gateway or another party on the path replaces the key, no field decrypts, and the backend refuses the request before inference. That party therefore cannot get a response to teep's encrypted fields encrypted to its own key.
- That party can still replace every encrypted field with an empty string, which the backend does not decrypt, and replace the key. The backend then answers a request without teep's protected content.
- Teep refuses a request in which it encrypts no field before it is sent (the proxy answers HTTP 502), because that request carries no binding. Examples are a chat request whose messages all have `null` content and no tool fields, and a score request without `text_1` and `text_2`.
- A provider that refuses version 3 makes the request fail with its upstream error. Teep does not send the request again with an older version.
- Response fields carry no associated data, and teep does not check the per-response signature of the backend.

Version 3 has two limits. [NearCloud sealed chat](#nearcloud-sealed-chat) uses v4 to address them.

- **Forged responses:** the backend encrypts each response field to the key in `X-Client-Pub-Key` only, without a key of its own ([`encrypt_string` in inference-proxy `71ab6d13`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption.rs#L712-L748)). The NearCloud gateway, or another party that sees that header, can therefore replace a response field with its own text encrypted to teep's key, and teep accepts it.
- **Replay:** a party that has a copy of the encrypted request can send it again with the same key. The backend runs the request again and encrypts the response to teep's key, so that party cannot read it.
- **Version 4:** it encrypts the whole request with a time stamp and a nonce, and the reference backend checks for repeated nonces. Teep cannot establish fleet-wide replay protection. It derives the response key from the key exchange of the request, so forging a reply requires the shared secret ([`docs/e2ee.md` in inference-proxy `71ab6d13`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/docs/e2ee.md)).

**Known plaintext request fields (NearDirect and NearCloud):**

| Endpoint | Plaintext request fields |
|---|---|
| Chat completions | Structural request metadata such as `role`, `tool_call_id`, `type`, `id`, `index`, and other non-sensitive wrapper fields |
| Embeddings | Request wrapper metadata such as `encoding_format`, `dimensions`, and other non-sensitive wrapper fields |
| Image generation | Request wrapper metadata such as `n`, `size`, `quality`, `style`, and other non-sensitive wrapper fields |
| Reranking | Request wrapper metadata such as non-sensitive top-level parameters |
| Score | Request wrapper metadata; sensitive inputs `text_1` and `text_2` are encrypted |

**Known plaintext response fields (NearDirect and NearCloud):**

| Endpoint | Plaintext response fields |
|---|---|
| Chat completions | Structural metadata including top-level `id`, `object`, `created`, `model`, optional `system_fingerprint`; `choices[].index`, `choices[].finish_reason`, `choices[].message.role`/`choices[].delta.role`, tool-call metadata (`tool_call_id`, `id`, `type`), usage counters (`usage.*`), and other numeric/index metadata |
| Embeddings | Top-level metadata (`id`, `object`, `created`, `model`, `usage.*`) and per-item metadata (`data[].index`, `data[].object`) |
| Image generation | Top-level metadata (for example `created`); if upstream returns URL-form image output, `data[].url` remains plaintext while `b64_json`/`revised_prompt` are encrypted |
| Reranking | Numeric/index metadata (for example `results[].index`) |
| Score | `data[].score` plaintext numeric response (known upstream NearAI limitation) |

**E2EE request fields encrypted (NearDirect and NearCloud):**

| Endpoint | Encrypted fields |
|---|---|
| Chat completions | `messages[].content`, `messages[].reasoning_content`, `messages[].reasoning`, `messages[].refusal`, `messages[].name`, `messages[].audio.data`, `messages[].tool_calls[].function.name`, `messages[].tool_calls[].function.arguments`, `messages[].function_call.name`, `messages[].function_call.arguments`; top-level: `tools[].function.name`, `tools[].function.description`, `tools[].function.parameters`, `tool_choice.function.name`, `function_call.name` (object form) |
| Embeddings | `input` when it is a JSON string or a JSON array of strings. Token-ID arrays and other non-string array elements are rejected by teep in E2EE mode because NearAI leaves non-string elements plaintext |
| Image generation | `prompt` |
| Reranking | `query`; `documents[]` when each document is a JSON string; `documents[].text` when documents are JSON objects. Other document object metadata remains plaintext |
| Score | `text_1`, `text_2` |
| Completions (NearDirect) | `prompt` as a string or an array of strings. Every other field that teep accepts passes in plaintext: the sampling and limit fields (`max_tokens`, `temperature`, `top_p`, `n`, `stream`, `seed` and similar), `stop` (the stop sequences, which can hold text) and `user` (an end-user identifier). Teep accepts `logprobs`, `prompt_logprobs` and `suffix` only as `null`, and `echo` and `return_token_ids` only as `null` or `false`. Any other field, a duplicate member, a prompt of token ids and an empty prompt array are rejected in E2EE mode, because their content would travel or return unencrypted |

**E2EE response fields encrypted (NearDirect and NearCloud):**

| Field | Encrypted | Notes |
|---|---|---|
| `choices[].message.content` | Yes | When `content` is a JSON string. This excludes multimodal content-part arrays |
| `choices[].message.content[].text` | Yes | When `content` is a JSON array of content-part objects; only each part's `text` leaf is encrypted |
| `choices[].delta.content` | Yes | Streaming string chunks |
| `choices[].message.reasoning_content` | Yes | |
| `choices[].delta.reasoning_content` | Yes | Streaming |
| `choices[].message.reasoning` | Yes | |
| `choices[].message.refusal` | Yes | |
| `choices[].delta.refusal` | Yes | Streaming |
| `choices[].message.name` | Yes | |
| `choices[].message.audio.data` | Yes | |
| `choices[].message.tool_calls[].function.name` | Yes | |
| `choices[].message.tool_calls[].function.arguments` | Yes | |
| `choices[].delta.tool_calls[].function.name` | Yes | Streaming |
| `choices[].delta.tool_calls[].function.arguments` | Yes | Streaming |
| `choices[].message.function_call.name` | Yes | Deprecated format |
| `choices[].message.function_call.arguments` | Yes | Deprecated format |
| `choices[].delta.function_call.name` | Yes | Deprecated format, streaming |
| `choices[].delta.function_call.arguments` | Yes | Deprecated format, streaming |
| `choices[].logprobs.content[].token` | Yes | |
| `choices[].logprobs.content[].bytes` | Yes | |
| `choices[].logprobs.refusal[].token` | Yes | |
| `choices[].logprobs.refusal[].bytes` | Yes | |
| `choices[].logprobs.content[].top_logprobs[*].token` | Yes | Recursive |
| `choices[].logprobs.content[].top_logprobs[*].bytes` | Yes | Recursive |
| `choices[].logprobs.refusal[].top_logprobs[*].token` | Yes | Recursive |
| `choices[].logprobs.refusal[].top_logprobs[*].bytes` | Yes | Recursive |
| `data[].b64_json` | Yes | Images |
| `data[].revised_prompt` | Yes | Images |
| `data[].embedding` | Yes | Embeddings |
| `results[].document.text` | Yes | Reranking; other object metadata remains plaintext |
| `results[].relevance_score` | Yes | Reranking. E2EE version 3 encrypts the score as a JSON number, and the backend sorts the results by score; a plaintext, null, empty or missing score fails |
| `data[].score` | No | Score response is currently plaintext from upstream (known upstream NearAI limitation) |
| `score` (top level) | Yes | Score. NEAR encrypts it as a JSON value ([inference-proxy `encrypt_response_fields`](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption.rs#L952-L960)); a plaintext or empty score fails, and a missing or null score passes as absent |
| `choices[].text` | Yes | Completions (NearDirect), JSON and streaming. Each choice must carry `text`; besides it only `index`, `finish_reason`, `stop_reason` and `matched_stop`, and `logprobs`, `prompt_logprobs`, `token_ids` and `prompt_token_ids` only as `null`. A NEAR completions stream must end with `[DONE]` |

NEAR serializes `data[].embedding`, `results[].relevance_score`, the logprobs
`bytes` arrays and a top-level `score` to JSON before it encrypts them, so
their ciphertext is never an empty string. teep refuses an empty string in
one of these fields when the session requires it encrypted. NEAR sends an
empty string field, such as an empty `results[].document.text`, as an
unencrypted empty string, and teep accepts it.

#### Tool calls under E2EE

Tool calls work with E2EE on for NearDirect. teep encrypts the tool fields
that the request table above lists. It sends the request with
`stream: true`. It decrypts each tool-call `name` and `arguments` before it
writes the response to the client:

- **Streaming client:** teep writes each upstream chunk with its tool-call
  fields decrypted. It adds no field and removes no field.
- **Non-streaming client:** teep joins the tool-call deltas by `index` into
  `choices[0].message.tool_calls`, with `id`, `type`, `function.name` and the
  complete `function.arguments`. The message has `"content": null` when the
  model sends no text.

NearAI tool-call chunks differ from the OpenAI format: after the first
tool-call chunk, each `delta` carries `"role": null` and `"content": null`,
and each `delta.tool_calls` entry carries `"id": null` and
`"function": {"name": null, ...}` where OpenAI omits those keys.

The plaintext NearAI stream (`e2ee = false`) produces the same null values, so
E2EE does not introduce them. A client whose schema rejects `null` fails on
these chunks regardless of E2EE mode.

Observed on 2026-11-13 with NearDirect `z-ai/glm-5.3-flash`, one tool
definition and `tool_choice: "auto"`:

| E2EE | Client `stream` | Result |
|---|---|---|
| On | true | HTTP 200; the tool call and its arguments arrive decrypted in the stream; `finish_reason` is `tool_calls` |
| Off (`e2ee = false`, `e2ee_usable` in `allow_fail`) | true | HTTP 200; the same chunk form, with the same null values |
| On | false | HTTP 200; `message.tool_calls` holds one call whose `arguments` parse as JSON; `finish_reason` is `tool_calls` |

With E2EE off and the default policy, teep blocks the request, because
`e2ee_usable` is enforced for NearDirect.

### NearDirect

**Upstream:** Model TEE inference-proxy instances at `*.completions.near.ai`.
With the default `base_url = "https://completions.near.ai"` (or
`https://api.near.ai`), both `serve` and `verify` resolve the model host
through `/endpoints`; setting `[providers.neardirect].base_url` to a specific
HTTPS backend origin disables `/endpoints` discovery while keeping all
attestation, TLS, and E2EE checks active.

The `/v1/models` catalog remains gateway-provided, and `teep verify` skips the
chat probe for the five NEAR models serving other endpoints (see
[models the probe does not cover](providers/near/near_attestation.md#models-the-probe-does-not-cover)).
The streaming chat probe checks delta encryption and warns when log
probabilities appear, while the inference relay enforces log-probability
encryption policy on every chunk.

**E2EE protocol:** Ed25519/X25519 ECDH + XChaCha20-Poly1305 (field-level encryption).

**Connection model:** Each request resolves an immutable route once, verifies
the authority and its TLS SPKI, and publishes one atomic authorization for a
pooled transport scoped to provider, authority, and attested SPKI. Every new
connection enforces TLS 1.3, WebPKI, Certificate Transparency, and SPKI
matching before sending request bytes (HTTP/2 multiplexes concurrent streams;
HTTP/1.1 reuses sequentially).

Verified authorizations remain reusable while their attested identity and
required keys stay valid, until invalidation, eviction, or process exit.
Evidence expiration alone does not trigger renewal; see
[authorization reuse and approval withdrawal](transport/README.md#routes-and-authorizations).

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes | Sensitive fields encrypted; streaming forced when E2EE active |
| Embeddings | `/v1/embeddings` | Yes | Sensitive fields encrypted; supports string and array input formats |
| Audio transcriptions | `/v1/audio/transcriptions` | Refused when E2EE is enabled | Multipart requests use attested TLS to the model TEE when E2EE is disabled |
| Image edits | `/v1/images/edits` | Refused when E2EE is enabled | Multipart; attested TLS to the model TEE when E2EE is disabled |
| Privacy classify and redact | `/v1/privacy/classify`, `/v1/privacy/redact` | Refused when E2EE is enabled | NEAR does not decrypt an encrypted `input` on these endpoints (2026-11-14). Attested TLS to the model TEE when E2EE is disabled |
| Responses | `/v1/responses` | Refused when E2EE is enabled | NEAR model hosts answer 404 (2026-11-14); with E2EE disabled teep relays NEAR's answer |
| Image generation | `/v1/images/generations` | Yes | Sensitive fields encrypted; `prompt`, `b64_json`, and `revised_prompt` encrypted |
| Reranking | `/v1/rerank` | Yes | Sensitive fields encrypted; `query` and `documents[]` encrypted |
| Score | `/v1/score` | Request only | Request fields (`text_1`, `text_2`) encrypted; response `data[].score` currently plaintext (known upstream NearAI limitation) |
| Completions | `/v1/completions` | Yes | `prompt` encrypted; `choices[].text` decrypted. NEAR's gateway refuses E2EE on this endpoint ("End-to-end encryption is not supported on /v1/completions", 2026-11-14), so NearCloud has no completions route |

---

### NearCloud

**Upstream:** Two-layer TEE architecture. Gateway TEE at `cloud-api.near.ai` routes requests to per-model inference-proxy instances.

**E2EE protocol.** NearCloud uses v3 field encryption by default. Models selected for [sealed chat](#nearcloud-sealed-chat) can use only the chat row below.

**Connection model:** Attestation-bound pooled HTTP/2 to the gateway TEE at `cloud-api.near.ai`. The `tls_key_binding` factor and inference transport pin the authenticated gateway TLS fingerprint (the model backend fingerprint stays a separate evidence field). The same atomic authorization and connection rules as NearDirect apply, and each encrypted request uses a fresh E2EE session with the attested model key.

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes | Gateway forwards E2EE headers to model TEE |
| Embeddings | `/v1/embeddings` | Yes | Gateway forwards E2EE headers to model TEE |
| Audio transcriptions | `/v1/audio/transcriptions` | Refused when E2EE is enabled | With E2EE disabled, attested TLS to the gateway TEE, which reads the request |
| Image edits | `/v1/images/edits` | Refused when E2EE is enabled | With E2EE disabled, attested TLS to the gateway TEE |
| Privacy classify and redact | `/v1/privacy/classify`, `/v1/privacy/redact` | Refused when E2EE is enabled | With E2EE disabled, attested TLS to the gateway TEE |
| Responses | `/v1/responses` | Refused when E2EE is enabled | The gateway implements this stateful API itself and stores responses; with E2EE it fails for NEAR's own models (2026-11-14). With E2EE disabled, attested TLS to the gateway TEE |
| Image generation | `/v1/images/generations` | Yes | Gateway forwards E2EE headers to model TEE |
| Reranking | `/v1/rerank` | Yes | Gateway forwards E2EE headers to model TEE |
| Score | `/v1/score` | Request only | Request fields (`text_1`, `text_2`) encrypted; response `data[].score` currently plaintext (known upstream NearAI limitation) |

By default NearCloud keeps the same NearAI field-encryption behavior as NearDirect for the supported endpoints, but its TLS binding is to the gateway only rather than to the underlying per-model inference machine. Audio is not supported because the multipart request body cannot use the current field-encryption protocol. Gateway TLS pinning alone does not protect the multipart body through to the model backend.

Every supported NearCloud request sends the authenticated model key as
`X-Model-Pub-Key`, including TLS-only requests, though gateway routing can
ignore this hint and it does not prove non-chat backend affinity. E2EE recovery
requires an [exact supported key rejection](transport/retries.md#recognized-provider-responses),
so generic image errors retain authorization and do not replay. See
[NEAR routing and limitations](providers/near/near_attestation.md#nearcloud-model-routing)
for mandatory TLS-only model-key binding and gateway authentication rules.

**E2EE field coverage:** Matches the shared NearAI tables above; score response `data[].score` is currently plaintext due to a known upstream NearAI limitation.

---

#### NearCloud sealed chat

Use [`near_v4_models`](../README_ADVANCED.md#near-ai-cloud-gateway-tls-pinning)
to select Ed25519 v4 at `/v1/chat/completions`. Selected models are restricted
to chat completions (other configured NearCloud endpoints return HTTP 403
before attestation, and no error falls back to v3).

[Request preparation](../internal/e2ee/near_v4.go) seals the normalized JSON
(including tool definitions and arguments) with X25519 and XChaCha20-Poly1305,
binding the reply key, path, model, stream flag, timestamp, and fresh nonce.
Teep sends `X-Encryption-Version: 4`, `X-No-Aliasing: true`, the signing
algorithm, and client and model public keys; the gateway still sees the model,
stream flag, ciphertext, routing headers, sizes, and timing.

The [response reader](../internal/e2ee/near_v4_response.go) authenticates
buffered replies and each stream event with a key derived from the request
secret, nonce, reply key, and response salt, discarding outer metadata and
checking supplied IDs against the encrypted payload. For streaming, teep
verifies event order, salt consistency, and a sealed end event with exact
event count before releasing `[DONE]`. An abort or incomplete stream fails and
cannot confirm E2EE success, though earlier authenticated chunks may have
already reached the client.

The [gateway limitations](attestation_gaps/near_gateway_integrity.md)
still apply. Anyone who acquires the static model private key can derive
the response key from recorded traffic. Teep cannot verify the final
engine input or infer that a particular replica served the request.

### Chutes

Teep sends encrypted inference to `https://api.chutes.ai/e2e/invoke`.
The platform API also handles attestation and instance discovery.
Inference with E2EE disabled uses `https://llm.chutes.ai`.

**E2EE protocol:** ML-KEM-768 (post-quantum KEM) + ChaCha20-Poly1305 (full-body encryption).

**Connection model:** Standard TLS. Chutes encrypts each request and non-streaming response as one binary blob. Streaming responses use separate encrypted chunks.

| Endpoint | `X-E2E-Path` | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes | Full-body encryption; streaming via `e2e_init` + `e2e` SSE events |
| Embeddings | `/v1/embeddings` | Yes | Full-body encryption; same protocol as chat |

Chutes encrypts all JSON request body fields, including tool definitions
and arguments, while routing headers remain visible to the platform
([Chutes guide](providers/chutes/chutes_support.md)). Model response content
is encrypted, while outer SSE metadata (usage and error events) remains
visible. See [stream completion](providers/chutes/chutes_support.md).

**Wire format:**
- Request: `[KEM_CT(1088) || nonce(12) || gzip(JSON) ciphertext || tag(16)]`, sent as `Content-Type: application/octet-stream`
- Response (streaming): `e2e_init` SSE event carries KEM ciphertext for response key derivation; `e2e` SSE events carry per-chunk ChaCha20-Poly1305 ciphertext
- Response (non-streaming): Same full-body AEAD scheme as request

---

### Venice

**Upstream:** Venice TEE API, typically at `https://api.venice.ai`.

Default [Venice near-v4 routes](providers/venice/venice_support.md#sealed-chat-through-near)
cover the five NEAR-backed models, seal the chat body including tools,
authenticate the response, and preserve the requested stream mode. The
following field coverage applies to Venice `v1` routes (the default for
the five ACI/1 compatibility models, and optional on NEAR-backed models
when overridden in config).

**E2EE protocol:** secp256k1 ECDH + AES-256-GCM (field-level encryption).

**Connection model:** Standard TLS with E2EE field encryption. Streaming is forced when E2EE is active.

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/api/v1/chat/completions` | Yes | `stream=true` forced; response decrypted from SSE chunks |

Venice only exposes chat completions. No other endpoints are available.

**E2EE request fields encrypted:**

| Field | Encrypted |
|---|---|
| `messages[].content` | Yes (text string or serialized VL content array) |

**E2EE response fields encrypted:**

| Field | Encrypted | Notes |
|---|---|---|
| `choices[].delta.content` | Yes | Streaming string chunks only |

**E2EE field coverage:** Venice `v1` encrypts `messages[].content` (text string or serialized multimodal content array) in requests and string `choices[].delta.content` chunks in SSE responses. Other message fields (`tool_calls`, `name`, `reasoning_content`) and top-level fields remain plaintext. Venice `v1` uses `X-Venice-TEE-*` headers and secp256k1/AES-256-GCM rather than the NearAI protocol or `X-Encrypt-All-Fields`.

---

### Phala Cloud and NanoGPT (ACI/1 Private AI Gateway)

#### ACI chat request fields

With E2EE enabled, both suites accept only the fields listed here and
the encrypted request fields listed for each suite below. Field names
are case-sensitive. The gateway and any relay can read these values.
Keep private text out of identifiers and stop sequences.

| Readable fields | Supported values |
|---|---|
| `model`, message `name` and `tool_call_id` | String identifiers |
| Message `role` | `system`, `developer`, `user`, `assistant`, `tool` or `function` |
| `stream`, `stream_options.include_usage`, `stream_options.include_obfuscation`, `logprobs`, `parallel_tool_calls` | Booleans. Teep sets upstream `stream` to true. |
| `n`, `max_tokens`, `max_completion_tokens`, `seed`, `top_k`, `top_logprobs` | Integers. Only `n=1` is supported. |
| `temperature`, `top_p`, `min_p`, `frequency_penalty`, `presence_penalty`, `repetition_penalty` | Numbers |
| `logit_bias` | Numeric values keyed by decimal token IDs |
| `reasoning_effort` | `none`, `minimal`, `low`, `medium`, `high` or `xhigh` |
| `stop` | String or array of strings |
| `response_format.type` | `text` or `json_object` |
| Top-level `function_call`, `tool_choice` | `auto`, `none` or a function name in `function_call.name` or `tool_choice.function.name` with `tool_choice.type=function`. Teep also accepts `tool_choice=required`. |
| `provider.aci_session_ids` | Teep supplies the verified session IDs for Phala Cloud. |
| Message `tool_calls[]` in v2.1 | Function call `id`, `type`, `index` and `function.name`. Only the arguments are encrypted. |

For v2.1, each tool call index must be a nonnegative safe integer by
numeric value. An omitted index uses the array position, starting at
zero. Teep refuses duplicate indexes within a message.

Teep refuses unknown fields before sending the request (`prompt`, `input`,
`metadata`, `suffix`, `content_blocks`, `reasoning_details`, and provider
extensions). Both suites refuse non-empty content in `prediction`, `tools`,
`functions`, `response_format.json_schema`, and message `function_call`,
`refusal`, and `audio`, while v2 also refuses content in message `reasoning`,
`reasoning_content`, and `tool_calls`. Empty placeholders carry no text and
are accepted.

#### Canonical ACI v2.1

Canonical Phala Cloud keysets require [v2.1](providers/phalacloud/phalacloud_support.md#tls-and-e2ee).
For each chat, teep generates an ephemeral X25519 client key and random request
secret, sealing the secret and the SHA-256 digest of the canonical encrypted
body to the authenticated gateway key with associated data binding the client
reply key. Teep rejects duplicate JSON members, malformed Unicode, unsafe
numbers, and non-reproducible request hashes, and always requests `stream=true`
upstream.

| Direction | Encrypted fields |
|---|---|
| Request | `messages[].content` as JSON, `reasoning`, `reasoning_content` and `tool_calls[].function.arguments` in each message |
| Response | `choices[].delta.content`, `reasoning`, `reasoning_content`, `refusal` and `tool_calls[].function.arguments` in each delta, plus `choices[].logprobs` |

Protocol checks enforced on canonical ACI v2.1 streams and buffered responses:

- **Readable metadata and single choice:** Names, identifiers, model, and
  generation parameters remain readable. Teep requires at most one choice with
  a consistent choice index, preserves JSON-looking strings as strings, and
  refuses tool definitions and unsupported free text.
- **Tool call tracking:** Teep rejects duplicate tool indexes within an event
  and conflicting IDs or function names across events. Before releasing `[DONE]`
  or returning a buffered response, every tool call must have an ID, type,
  name, and encrypted arguments (accumulated within a 10 MiB tool-identity
  buffer).
- **Per-event authentication and receipts:** Teep verifies version, suite,
  applied flag, event-stream media type, response ID pinning, and each JSON
  event's MAC before decryption and delivery, rejecting unknown SSE fields and
  requiring `[DONE]`. The signed receipt authenticates the complete upstream
  stream bytes including event order; non-streaming clients receive reassembled
  content only after receipt verification.

#### ACI v2 with secp256k1

The following coverage applies to v2-only Phala Cloud keysets and to
NanoGPT compatibility reports.

**Upstream:** Phala Cloud's TEE-only gateway host `tee.redpill.ai`, and NanoGPT at `nano-gpt.com`, which forwards its ACI/1 models to the same private-ai-gateway. See [Phala Cloud provider support](providers/phalacloud/phalacloud_support.md) and [NanoGPT provider support](providers/nanogpt/nanogpt_support.md).

**E2EE protocol:** E2EE v2 of the private-ai-gateway (`secp256k1-aes-256-gcm-hkdf-sha256`) uses per-field secp256k1 ECDH, HKDF-SHA256, and AES-256-GCM to the gateway E2EE key bound in the gateway quote. Each field's associated data binds its field path, request model, 32-byte request nonce, request timestamp, and (for responses) response ID so ciphertext cannot move across fields, requests, or models. E2EE is enabled by default for Phala Cloud and off by default for NanoGPT (see [NanoGPT provider support](providers/nanogpt/nanogpt_support.md#tls-and-e2ee)).

**Connection model:** Phala Cloud pins pooled connections to `tee.redpill.ai` against the attested keyset TLS key (`tls_key_binding` enforced) and pins verified upstream sessions in `provider.aci_session_ids` (refusing client requests that set any `aci_` field under `provider`). NanoGPT uses standard TLS. Both force upstream streaming, require `[DONE]`, and reassemble responses for non-streaming clients.

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes (ACI/1 models) | `stream=true` forced; response decrypted from SSE chunks |
| Embeddings (Phala Cloud) | `/v1/embeddings` | Refused when E2EE is enabled | Refused with HTTP 403 (`e2ee_not_covered`) while `e2ee = true` |

**E2EE request fields encrypted:**

| Field | Encrypted |
|---|---|
| `messages[].content` | Yes (text string, or the compact JSON of a structured content array; a string whose text is a JSON array is sent as one text part, `[{"type":"text","text":…}]`, because the gateway restores every plaintext that parses as an array as structured content) |

**E2EE response fields encrypted:**

| Field | Encrypted | Notes |
|---|---|---|
| `choices[].delta.content` | Yes | |
| `choices[].delta.reasoning` | Yes | |
| `choices[].delta.reasoning_content` | Yes | |

**Fail closed:** teep rejects a response chunk that carries a non-empty content field that is not encrypted or does not decrypt, or that carries content E2EE v2 does not encrypt: tool calls, function calls, refusals, audio, logprobs, a non-streaming `message` or `text`, more than one choice, or a response id that differs from the first chunk's. A request with `n` other than 1 is refused. A response that NanoGPT returns in plaintext, for example because it did not forward the E2EE headers, fails.

**Authentication of v2 responses:** Because E2EE v2 does not bind `X-Client-Pub-Key` in requests and uses public associated data on responses, an active relay (such as NanoGPT or a TLS intermediary) can replace the client key, forge or reorder chunks, and satisfy `e2ee_usable`.

Response authenticity in ACI/1 therefore relies on signed receipts (`e2ee-v2` §3.2 and §7, `ACI/1` §7). Phala Cloud verifies the signed receipt for every successful response in `teep serve` and for the probe in `teep verify` (buffering non-stream responses until verification succeeds; see [Receipts](providers/phalacloud/phalacloud_support.md#receipts)). Without receipts (as on NanoGPT), response-ID pinning and `[DONE]` checks detect only accidental errors, not an active relay.

**Other attestation formats:** E2EE v2 encrypts only to a key from an ACI/1 attestation. A Phala Cloud or NanoGPT model that answers with the dstack or Chutes format fails closed when E2EE is enabled.

#### Compatibility response checks

On Venice and NanoGPT ACI compatibility routes, `teep verify` reports
[receipt and transformation failures](attestation_gaps/aci_gateway.md#compatibility-session-and-receipt-evidence)
after a successful encrypted probe. For these two checks, replay uses the
recorded outcome only to identify completed activity and cannot establish a
receipt pass; without a completed exchange both checks stay skipped under
default policy.

`teep serve` sends no startup chat. After each successful relay it logs both
failures and counts them in `exchange_checks`, keeping response checks separate
from the cached report. No session or receipt lookup runs on compatibility
routes.

### Tinfoil Cloud (`tinfoil_v3_cloud`)

**Upstream:** Tinfoil router at `https://inference.tinfoil.sh`, which routes to per-model inference enclaves.

**E2EE protocol:** EHBP — HPKE X25519 + AES-256-GCM (full-body encryption).

**Connection model:** TLS-bound to the router enclave. Teep fetches `/.well-known/tinfoil-attestation?nonce=<64hex>`, verifies the Tinfoil V3 attestation document, checks the live TLS peer SPKI against `report_data.tls_key_fp`, and then verifies the upstream inference TLS peer against the same attested fingerprint. The EHBP key belongs to the router, not the per-model inference enclave. The router decrypts, forwards to the model enclave internally, and re-encrypts the response.

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes | Full-body EHBP encryption; streaming and non-streaming supported |
| Responses | `/v1/responses` | Yes | Full-body EHBP encryption; streaming and non-streaming supported |
| Embeddings | `/v1/embeddings` | Yes | Full-body EHBP encryption |
| Audio transcriptions | `/v1/audio/transcriptions` | Refused when E2EE is enabled | Tinfoil's E2EE (EHBP) in teep does not cover this multipart endpoint, so teep refuses it with HTTP 403 when E2EE is enabled. With E2EE disabled, it forwards over attested, SPKI-pinned TLS |
| Text-to-speech | `/v1/audio/speech` | Yes | Full-body EHBP encryption |

**E2EE field coverage:** EHBP encrypts the entire HTTP request and response body. There are **no field-level encryption gaps** — all request fields (messages, tools, parameters) and all response fields (content, tool_calls, usage) are encrypted by construction. Adding new OpenAI API fields requires zero changes to the encryption layer.

**Wire format:**
- Request: Chunked EHBP frames (`[4-byte length][AEAD ciphertext]`), sent as `Content-Type: application/json` with `Ehbp-Encapsulated-Key` header carrying the HPKE encapsulated key
- Response: Encrypted replies use the same chunked EHBP frames and exactly one `Ehbp-Response-Nonce` header with a 32-byte nonce. See the [transport rules](transport/README.md) for plaintext error diagnostics.

**Model listing:** `/v1/models` is listed through the router base URL and returned by teep's proxy-aggregated model endpoint with `tinfoil_v3_cloud:` prefixes.

---

### Tinfoil Direct (`tinfoil_v3_direct`)

**Upstream:** Per-model inference enclaves resolved via the router's `/.well-known/tinfoil-proxy` discovery endpoint. The discovery response maps model IDs to backend enclave domains such as `gemma4-31b-1.inf10.tinfoil.sh`; teep validates that selected domains end in Tinfoil-owned suffixes before using them.

**E2EE protocol:** Same as Tinfoil Cloud — EHBP (HPKE X25519 + AES-256-GCM full-body encryption).

**Connection model:** TLS-bound directly to the selected per-model inference enclave. Teep fetches the enclave's Tinfoil V3 attestation with a client nonce, verifies the live attestation TLS peer SPKI, then verifies the upstream inference TLS peer against the attested `tls_key_fp`. The EHBP key belongs to the inference enclave itself, providing end-to-end encryption without a router intermediary.

| Endpoint | Upstream Path | E2EE | Notes |
|---|---|---|---|
| Chat completions | `/v1/chat/completions` | Yes | Full-body EHBP encryption; streaming and non-streaming supported |
| Responses | `/v1/responses` | Yes | Full-body EHBP encryption; streaming and non-streaming supported |
| Embeddings | `/v1/embeddings` | Yes | Full-body EHBP encryption |
| Audio transcriptions | `/v1/audio/transcriptions` | Refused when E2EE is enabled | Tinfoil's E2EE (EHBP) in teep does not cover this multipart endpoint, so teep refuses it with HTTP 403 when E2EE is enabled. With E2EE disabled, it forwards over attested, SPKI-pinned TLS |
| Text-to-speech | `/v1/audio/speech` | Yes | Full-body EHBP encryption |

**E2EE field coverage:** Identical to Tinfoil Cloud — full-body EHBP, no field-level gaps.

**Key ownership distinction:** In `tinfoil_v3_direct`, the HPKE public key in the attestation belongs to the inference enclave. In `tinfoil_v3_cloud`, it belongs to the router. Both use the same EHBP wire format.

**Direct routing details:** The direct resolver caches model-to-enclave mappings for 5 minutes. When a request includes `prompt_cache_key`, teep uses deterministic hash-based sticky routing across a model's available enclave domains; otherwise it chooses the lexicographically first domain for deterministic behavior. Attestation and cache keys include the selected backend domain so multiple enclaves for the same model cannot collide.

**Model listing:** Teep's model list for `tinfoil_v3_direct` is still fetched from the router base URL, not from each direct enclave.

---

## E2EE Protocol Comparison

| Property | NearDirect / NearCloud (v3) | NearCloud / Venice (NEAR v4) | Venice v1 | ACI/1 v2 & v2.1 (Phala Cloud / NanoGPT) | Chutes | Tinfoil |
|---|---|---|---|---|---|---|
| Encryption scope | Per-field (requests and most responses) | Full sealed chat body | Per-field (`messages[].content` and `delta.content`) | Per-field (`content` in v2; `content`, `reasoning*`, `tool_calls[].function.arguments`, `refusal`, `logprobs` in v2.1) | Full-body | Full-body |
| Key exchange | ECDH (Ed25519→X25519) | X25519 (from Ed25519 model key) | ECDH (secp256k1) | secp256k1 ECDH (v2) or X25519 sealed request secret (v2.1) | ML-KEM-768 (post-quantum) | HPKE X25519 (RFC 9180) |
| Symmetric cipher | XChaCha20-Poly1305 | XChaCha20-Poly1305 | AES-256-GCM | AES-256-GCM (v2) or AES-256-GCM with per-event MAC (v2.1) | ChaCha20-Poly1305 | AES-256-GCM |
| E2EE headers | `X-Signing-Algo`, `X-Client-Pub-Key`, `X-Encryption-Version`, `X-Encrypt-All-Fields` | `X-Encryption-Version: 4`, `X-No-Aliasing: true`, `X-Signing-Algo`, `X-Client-Pub-Key`, `X-Model-Pub-Key` (plus `X-Venice-*` on Venice) | `X-Venice-TEE-Client-Pub-Key`, `X-Venice-TEE-Model-Pub-Key`, `X-Venice-TEE-Signing-Algo` | ACI v2 and v2.1 encryption headers (plus `X-ACI-Keyset-Digest` on canonical responses) | `X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`, `X-E2E-Stream`, `X-E2E-Path` | `Ehbp-Encapsulated-Key` (request), `Ehbp-Response-Nonce` (response) |
| Request encryption | All sensitive JSON fields | Normalized chat JSON including tools | `messages[].content` | Strict allowlist; encrypted text and argument fields per suite (unsupported free-text fields refused) | Entire body (gzipped) | Entire body (chunked EHBP frames) |
| Response encryption | Sensitive fields encrypted; structural metadata and `/v1/score` `data[].score` plaintext | Authenticated buffered reply or sealed SSE events with event-count end marker | `choices[].delta.content` in SSE chunks | Encrypted delta fields per suite; v2.1 authenticates each event with MAC; Phala Cloud verifies signed receipts | Encrypted model chunks, plaintext outer SSE fields | Entire body (chunked EHBP frames) |
| New field coverage | Requires code change per field | Automatic inside chat JSON | Requires code change per field | Strict allowlist refuses unknown fields | Automatic by construction | Automatic by construction |
| Streaming | `stream=true` forced; relay decrypts SSE | Preserves client `stream` mode; authenticated SSE end marker | `stream=true` forced; relay decrypts SSE | `stream=true` forced; relay decrypts SSE and requires `[DONE]` | `e2e_init` and `e2e` SSE events; relay decrypts chunks | EHBP decrypts body to plaintext SSE |
| Post-quantum | No | No | No | No | Yes (ML-KEM-768) | No |
