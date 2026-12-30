# Venice Provider Support

Venice AI serves TEE-backed models behind an unattested HTTPS relay at
`https://api.venice.ai`. Teep supports three Venice backend formats: NEAR
sealed chat routes (`near-v4`, default for the five NEAR-backed models), ACI/1
gateway compatibility routes (`v1`, default for the five `-p` models), and
explicit legacy dstack model VM routes (`v1`).

Because Venice terminates TLS outside the TEE, none of these routes bind the
relay TLS certificate to a hardware quote. Request confidentiality relies on
end-to-end encryption to the attested key bound in `REPORTDATA`.

## Configuration and defaults

Configure `[providers.venice]` with `api_key_env = "VENICE_API_KEY"` or set
`VENICE_API_KEY` in the environment (see [README.md](../../../README.md)).

- **Default origin:** `https://api.venice.ai` (`base_url` must be an origin-only
  HTTPS URL with no path, query, fragment, or userinfo).
- **Default E2EE setting:** `e2ee = true`.
- **Opting out of E2EE:** Setting `e2ee = false` disables request and response
  encryption on `v1` routes, allowing the relay to read plaintext prompts and
  responses over TLS. Startup rejects `e2ee = false` when any `near-v4` route
  is configured.
- **Standalone verification:** `teep verify venice --model <id>` checks the
  attestation report, all replicas, and NRAS admission time before sending at
  most one encrypted probe chat through `provider.PrepareInference`. Offline
  verification and capture replay send no live chat.

## Supported endpoints and E2EE

Venice supports only chat completions (`/v1/chat/completions`, forwarded over
HTTP to `/api/v1/chat/completions` for both `v1` and `near-v4`; `near-v4` binds
the inner sealed request AAD to `/v1/chat/completions`). See
[API support](../../api_support.md#venice) for the complete endpoint matrix
and field-level coverage.

- **Venice `near-v4` (default for NEAR-backed models):** Seals the normalized
  chat body (including `tools` and `tool_choice`) to an Ed25519 model key using
  the NEAR v4 protocol and authenticates buffered replies and streaming
  completion. See [NEAR Cloud sealed chat](../../api_support.md#nearcloud-sealed-chat).
- **Venice `v1` (default for `-p` ACI/1 compatibility models; explicit opt-in
  for legacy dstack):** Uses secp256k1 ECDH and AES-256-GCM to encrypt
  `messages[].content` and decrypt streamed `choices[].delta.content`. Keep
  confidential data out of tool definitions, tool arguments, reasoning fields,
  and other unencrypted fields; Venice's `v1` relay also ignores `tools` on
  live models. The client sends an ephemeral response key in plaintext, so the
  relay can substitute it and decryption does not authenticate the sender.

## Discovery and verification

[Model discovery](../../../internal/provider/venice/models.go) reads
`/api/v1/models` and keeps entries that advertise TEE attestation or E2EE. Teep
rejects the whole list when the `data` array is missing or null, an entry fails
strict decoding, or any model ID is empty, padded with whitespace, or repeated.

A discovery listing does not authenticate a model or its upstream backend. For
`api.venice.ai`, teep defaults to the ten static routes in
[venice_routes.go](../../../internal/config/venice_routes.go) (five `near-v4`
routes for NEAR-backed models and five `v1` ACI/1 compatibility routes for `-p`
models). To replace the default route list (for example to configure `v1`
routes with `e2ee = false`), define `[[providers.venice.routes]]` entries in
TOML:

```toml
[providers.venice]
api_key_env = "VENICE_API_KEY"

[[providers.venice.routes]]
model = "e2ee-glm-5-3-p"
upstream_model = "z-ai/glm-5.3"
protocol = "v1"
format = "aci/1"
```

- Use `format = "dstack"` for a model-host quote, `format = "aci/1"` for a
  gateway compatibility quote, or `protocol = "near-v4"` with `format = "near"`
  for sealed chat.
- Custom Venice origins require an explicit `[[providers.venice.routes]]` list.
- Startup rejects an empty list, duplicate model IDs, or unsupported protocol
  and format pairs. Restart teep to apply route policy changes.
- Both `serve` and `verify` require an exact case-sensitive route match. Any
  unlisted model is refused before contacting Venice: chat, `/explore/attest`,
  and `/v1/tee/report` return HTTP 400 (`unknown_model`), and `/explore/infer`
  returns HTTP 200 with `error` set to `HTTP 400` in the Explore JSON body.

### Authorization caching, retries, and cooldowns

All Venice modes (`e2ee = true` and `e2ee = false`, `v1` and `near-v4`) share
the proxy [authorization store](../../transport/README.md#routes-and-authorizations),
keyed by configured authority, protocol, and exact model.

- Cached Venice authorizations expire after 1 hour (`AttestationCacheTTL`), or
  earlier when an ACI/1 keyset `not_after` timestamp arrives first. Note that
  a compatibility gateway quote does not authenticate `not_after`.
- When `e2ee = true`, key binding (`tee_reportdata_binding` or
  `gateway_tee_reportdata_binding`) must pass before teep admits an encryption
  key, even if `allow_fail` permits that factor to fail. If key admission fails
  on an otherwise allowed report, the proxy returns HTTP 502 without sending
  inference.
- Report queries (`/v1/tee/report`) read the current cached authorization for
  the configured authority and reject an explicit `authority` query parameter.
- The proxy and standalone verification each make at most one
  [inference attempt](../../transport/retries.md#venice-and-nanogpt). On
  `near-v4`, HTTP 421 with `e2ee_attestation_stale` invalidates the used
  authorization generation without retrying automatically. Venice defines no
  structured stale-key refusal for `v1`.
- If attestation returns HTTP 429, teep applies a
  [30 to 60 second cooldown](../../transport/retries.md#venice-attestation-cooldown)
  to that model entry while allowing other models to verify independently.

## Attestation formats and trust boundaries

| Format | Attestation endpoint | What the quote covers | What remains unverified |
| --- | --- | --- | --- |
| `v1` dstack | `/api/v1/tee/attestation` | Model VM TDX quote, secp256k1 address, and client nonce | Relay TLS certificate, [GPU location](../../attestation_gaps/gpu_cpu_binding.md), [model weights](../../attestation_gaps/model_weights.md), [dstack OS updates](../../attestation_gaps/dstack_integrity.md), [runtime compose changes](../../attestation_gaps/near_compose_manager.md), and [image provenance](../../attestation_gaps/near_image_provenance.md) |
| `v1` ACI/1 compatibility | `/api/v1/tee/attestation` | Gateway VM TDX quote, secp256k1 address, and client nonce | Model host CPU quote, full keyset binding (`aci_keyset_binding`), attested upstream sessions, signed receipts, relay TLS certificate, and [GPU location](../../attestation_gaps/gpu_cpu_binding.md) |
| `near-v4` sealed chat | `/api/v1/tee/attestation/near/4` | Separate NEAR gateway and model VM TDX quotes, Ed25519 addresses, and client nonce | Relay TLS certificate, Venice response receipts, [GPU location](../../attestation_gaps/gpu_cpu_binding.md), and [model weights](../../attestation_gaps/model_weights.md) |

For ACI/1 compatibility routes, online verification checks gateway TCB currency
and revocation against Intel PCS (`gateway_tee_tcb_current` and
`gateway_tee_tcb_not_revoked`). The absence of a model-host quote does not
exempt the gateway from TCB checks.

### Dstack evidence

Venice dstack routes require compose-manager verification even when a response
omits launcher or manager evidence. Teep verifies the manager TDX quote, Intel
PCS TCB status, client nonce, matching measurements, and signed action log
against `nearai/cvm-compose-files`.

A missing deployment source file or a local build in a staged compose file
fails `compose_manager_actions`, which Venice `v1` dstack enforces by default.
Verified actions still do not prove which model weights loaded or whether an
operator altered the workload after verification.

Dstack responses may include optional `ohttp_attestation` and
`ohttp_key_config` fields, which teep decodes strictly via `jsonstrict` and
reports unknown members under `response_schema`. Teep has no OHTTP endpoint,
does not verify OHTTP signatures, and never uses those fields for chat.

### Sealed chat through NEAR

The five NEAR-backed models in Venice's default route table use `near-v4`
sealed chat automatically when `e2ee = true`. To configure custom or explicit
`near-v4` routes, define `[[providers.venice.routes]]` in TOML:

```toml
[providers.venice]
api_key_env = "VENICE_API_KEY"
e2ee = true

[[providers.venice.routes]]
model = "e2ee-deepseek-v4-1-flash-1017"
upstream_model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
protocol = "near-v4"
format = "near"
```

Teep selects `near-v4` before authorization and fetches
`/api/v1/tee/attestation/near/4` with the public model ID, `ed25519`, and a
fresh client nonce. The [parser](../../../internal/provider/venice/near_v4.go)
enforces:

- Exact public model and configured upstream model on every replica, matching
  counts, a matching flat copy of the first report, and identical Ed25519 keys
  across replicas.
- Separate verification of the gateway TDX quote and every model TDX quote
  (including replicas that report the same VM ID; see
  [NEAR Cloud model instances](../near/near_attestation.md#nearcloud-model-instances)).
- Validation of optional `server_verification` metadata (rejecting duplicate
  JSON members and requiring `protocol == "near-v4"` when present); Venice
  assertions never pass a verification factor.
- Distinct gateway and model `REPORTDATA` binding: each model quote must bind
  the 32-byte Ed25519 model key and client nonce. The gateway key cannot
  authorize chat encryption.

For `near-v4` inference, teep validates WebPKI and Certificate Transparency on
the relay connection (`serve --offline` validates Certificate Transparency
using the embedded log list), sends
the public ID in `X-Venice-Model-Id` and key metadata in `X-Venice-TEE-*`, and
seals the normalized chat body (including `tools` and `tool_choice`) to
`/v1/chat/completions`. No failure falls back
to `v1` or triggers a second attempt. `--capture` records `near_v4: true` in
`manifest.json`, and `--reverify` refuses any mismatch between the captured
and configured protocol.

## Demonstrate the verification gaps

With `VENICE_API_KEY` set and default policy, run both checks separately (each
can send one encrypted test chat):

```sh
teep verify --model e2ee-glm-5-3-flash venice
teep verify --model e2ee-glm-5-3-p venice
```

- `e2ee-glm-5-3-flash` exercises the default `near-v4` sealed chat route.
- `e2ee-glm-5-3-p` exercises the default `v1` ACI/1 compatibility route. Compare
  the passing `gateway_tee_reportdata_binding` and `aci_key_custody` against
  the failing `aci_keyset_binding` and the four allowed
  [session and receipt failures](../../attestation_gaps/aci_gateway.md#compatibility-session-and-receipt-evidence).
- To observe compatibility response diagnostics in `teep serve`, send a chat to
  `venice:e2ee-glm-5-3-p` and inspect `/v1/tee/report` and the
  [dashboard counters](../../api_support.md#compatibility-response-checks).

## Policy and tests

Supply-chain policy lives in
[internal/provider/venice/policy.go](../../../internal/provider/venice/policy.go):
`v1` dstack uses `neardirect.SupplyChainPolicy()`, `v1` ACI/1 uses
`aci.GatewayImages()` (`ComposeBindingOnly`), and `near-v4` uses
`nearcloud.SupplyChainPolicy()`. Default `allow_fail` policies live in
[internal/attestation/allow_fail.go](../../../internal/attestation/allow_fail.go):

- **`v1` dstack (`VeniceDefaultAllowFail`):** Extends `DefaultAllowFail` with
  `sigstore_verification` (while enforcing `compose_manager_actions`).
- **`v1` ACI/1 (`VeniceACIDefaultAllowFail`):** Allows missing model-host
  evidence, `nvidia_signature`, `nvidia_nonce_client_bound`, `aci_keyset_binding`,
  `aci_session_verified`, `aci_session_host_attested`, `aci_receipt_verified`,
  and `aci_request_transformation_verified`. An explicit `allow_fail` list
  replaces these defaults; omitting `aci_keyset_binding` blocks compatibility
  routes.
- **`near-v4` sealed chat:** Adds `compose_manager_actions` to the Venice
  dstack defaults because upstream NEAR compose files can contain local builds.

### Known limitations

- Venice `v1` does not encrypt tool definitions, tool call arguments, or
  reasoning fields; do not rely on encrypted tool delivery over `v1`.
- Compatibility ACI/1 routes expose neither upstream session audits nor signed
  response receipts, and GPU evidence presence varies across models and
  responses.
- Venice `near-v4` does not authenticate the relay TLS certificate and does not
  provide signed Venice response receipts.

### Test coverage

- **Unit tests:** `internal/provider/venice/` covers route-scoped attestation
  parsing, `REPORTDATA` binding, discovery validation, `v1` E2EE, and `near-v4`
  relay verification (`testdata/near-v4.json.gz`).
- **Offline integration tests:**
  [venice_current_test.go](../../../internal/integration/venice_current_test.go)
  replays current default-config `near-v4` (`e2ee-deepseek-v4-1-flash-1017`) and
  ACI/1 (`e2ee-glm-5-3-p`) captures under
  [internal/integration/testdata/current/venice_near_v4/](../../../internal/integration/testdata/current/venice_near_v4/)
  and
  [internal/integration/testdata/current/venice_aci/](../../../internal/integration/testdata/current/venice_aci/),
  including protocol-mismatch refusal on `near-v4` replay.
  [venice_aci_test.go](../../../internal/integration/venice_aci_test.go)
  replays current ACI/1 verification and in-test mutations covering omitted and
  invalid GPU evidence.
  [venice_december_test.go](../../../internal/integration/venice_december_test.go)
  replays the historical `v1` dstack fixture under
  [internal/integration/testdata/venice_december/](../../../internal/integration/testdata/venice_december/)
  with supplemental compose sources
  ([venice_glm_sources.json.gz](../../../internal/integration/testdata/venice_glm_sources.json.gz)),
  verifying default enforcement, missing-source blocking, and gateway epoch
  consistency across the December survey models.
- **Concurrent replay tests:**
  [venice_concurrent_formats_test.go](../../../internal/integration/venice_concurrent_formats_test.go)
  verifies concurrent dstack and ACI/1 verification and proxy inference under
  both `e2ee = true` and `e2ee = false` without API keys.

See also [README_ADVANCED.md](../../../README_ADVANCED.md),
[transport and authorization caching](../../transport/README.md),
[retries](../../transport/retries.md),
[redirects](../../transport/redirects.md),
[transport tests](../../transport/testing.md), and
[sensitive data](../../sensitive_data.md).
