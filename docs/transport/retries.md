# Inference retry contracts

All providers share `authorizationStore` and `handleAuthorizedEndpoint` in the
proxy, with retry behavior controlled by provider capability flags set in
`registry.New`:

- **TLS-binding providers (`AllowAuthorizedRetry: true`):** `neardirect`,
  `nearcloud`, `tinfoil_v3_cloud`, `tinfoil_v3_direct`, and `phalacloud` run
  the shared authorized-inference loop in both `teep serve` and `teep verify`.
  That loop permits at most two attempts (one retry) under one caller deadline,
  creating a fresh encryption session and cleaning up rejected attempts before
  retrying. Connection-establishment retries cover both TLS-only and E2EE
  requests; key-rejection retries require E2EE.
- **Chutes with E2EE (`E2EEMaterialFetcher != nil`):** Runs `inferMaterialPool`
  (`chutesMaxAttempts = 3` total attempts) with single-use instance and nonce
  failover from `singleUseMaterial` (leader handoff) and the Chutes nonce pool.
- **Single-attempt providers (`AllowAuthorizedRetry: false`):** `venice`,
  `nanogpt`, and `chutes` with `e2ee = false` make at most one inference
  attempt and never retry automatically. A recognized rejection still removes
  only the authorization generation that sent the request.

An HTTP error alone does not prove that the provider did not process inference.

## Provider summary

| Provider | Proxy path | Connection-establishment retry | Pre-inference key or session rejection retry | Other inference retries | Standalone `teep verify` probe |
| --- | --- | --- | --- | --- | --- |
| `neardirect` | `inferAuthorized` | At most 1 (before `GotConn`) | At most 1 (E2EE: HTTP 400 `bad_request` / `Decryption failed` on 5 endpoints) | None | Same linear probe loop (at most 1) |
| `nearcloud` | `inferAuthorized` | At most 1 (before `GotConn`) | At most 1 (v3 HTTP 400 `Decryption failed` on chat or embeddings; v3/v4 HTTP 421 stale key on chat) | None | Same linear probe loop (at most 1) |
| `tinfoil_v3_cloud`, `tinfoil_v3_direct` (disabled) | `inferAuthorized` | At most 1 (before `GotConn`) | At most 1 (E2EE: HTTP 422 `urn:ietf:params:ehbp:error:key-config` without `Ehbp-Response-Nonce`) | None | Same linear probe loop (at most 1) |
| `phalacloud` | `inferAuthorized` | At most 1 (before `GotConn`) | At most 1 (E2EE: HTTP 412 `session_not_accepted`; TLS-only removes generation without replay) | Post-response receipt `GET` polls on HTTP 404 (not an inference replay) | Same linear probe loop (at most 1) |
| `chutes` (E2EE) | `inferMaterialPool` | Covered by material-pool loop | None (no `KeyRejection` envelope) | Up to 3 total attempts (`chutesMaxAttempts = 3`) before headers on retryable transport/5xx/prep errors, peer-claimed leader material, or `e2ee.ErrDecryptionFailed` | Single probe (no retry) |
| `chutes` (no E2EE) | `inferAuthorized` | None | None | None | Single probe (no retry) |
| `venice` | `inferAuthorized` | None | None (`near-v4` HTTP 421 removes generation without retry) | None | Single probe (no retry) |
| `nanogpt` | `inferAuthorized` | None | None | None | Single probe (no retry) |

## Retry and invalidation decisions

If an encrypted attempt selects ACI v2.1, both `serve` and `verify` require
v2.1 for the rest of that request; a retry obtaining a v2-only authorization
fails before sending another inference request.

| Outcome | Retry this request? | Authorization store action |
| --- | --- | --- |
| Typed DNS error marked temporary or timed out, or dial error before `GotConn` | At most once when `AllowAuthorizedRetry` is true and context is valid | Retain; re-acquire valid authorization |
| Exact supported key rejection before inference (E2EE attempt) | At most once when `AllowAuthorizedRetry` is true | Conditionally remove used generation; re-acquire authorization |
| Phala Cloud ACI/1 `session_not_accepted` (HTTP 412) | At most once (E2EE); TLS-only returns HTTP 412 without replay | Conditionally remove used generation; next request re-audits sessions |
| Phala Cloud receipt verification failure, missing `X-Receipt-Id`, or 2xx status other than 200 | No | Conditionally remove used generation (non-200 2xx also records cooldown) |
| Phala Cloud `aci_request_transformation_verified` failure | No | Warn if allowed; withhold buffered response if enforced (retaining generation); after stream delivery, remove used generation |
| Phala Cloud receipt request-hash mismatch or missing request `model` after service statements verified | No | Retain (specific to one client request) |
| Phala Cloud receipt endpoint, method, or model mismatch, or receipt unavailable after polling | No | Non-stream: retain. Stream: conditionally remove used generation |
| Phala Cloud stream interrupted before or after content delivery | No | Follow [Phala Cloud stream endings](../providers/phalacloud/stream_endings.md) (cancel before delivery; bounded drain and receipt check after delivery; remove generation only on gateway failure) |
| Exact NearCloud chat 421 stale-key rejection (TLS-only) or Venice `near-v4` 421 (`e2ee_attestation_stale`) | No | Conditionally remove used generation; next request re-verifies |
| Chutes E2EE attempt failure (`chutesRetryableError` or pre-header `e2ee.ErrDecryptionFailed`) | Up to 3 total attempts (`chutesMaxAttempts = 3`) before headers | Call `MarkFailed(chuteID, instanceID)` and retry with another instance from the nonce pool; terminal decryption failure or non-200 2xx calls `Invalidate(chuteID)` and removes the used generation |
| NanoGPT E2EE decryption failure or non-200 2xx status | No | Remove used generation, record cooldown, and set sticky E2EE failure (`StickyE2EEFailure`) until next passing verification |
| Origin TLS WebPKI, CT, or SPKI failure (including receipt `GET`) | No | Conditionally remove used generation |
| HTTPS forward-proxy handshake failure | No | Retain origin authorization, including replacement generations |
| Response authentication, decryption, or encryption-policy failure | No | Conditionally remove used generation and record negative-cache cooldown |
| Cancellation, deadline, network I/O failure, ambiguous EOF or connection reset, or protocol error after connection assignment | No | Retain; evidence expiration does not invalidate authorization |
| Local outbound socket capacity exhausted (`tlsct.ErrConnectionCapacity`) | No | Retain; return HTTP 503 with `Retry-After: 1` before response headers |
| Unexpected redirect, generic upstream error, or malformed rejection envelope | No | Retain authorization |

### Schema errors vs. decryption failures

Malformed JSON, invalid SSE framing, and oversize responses fail the request
without invalidating authorization. Only authentication, decryption, or
encryption-policy violations classify as `e2ee.ErrDecryptionFailed` — including
plaintext values in required encrypted fields, missing/null/non-numeric rerank
`relevance_score`, or missing completion `text`.

Missing structural fields and wrong-type containers (such as a missing
`data[].<field>`, non-object rerank `document`, or non-object chat content
part) fail as schema errors without invalidating authorization or starting a
cooldown, so one client's request parameter (such as `return_documents: false`)
cannot block other clients.

When an authenticated stream reports a decryption failure, teep discards any
pending partial SSE line so the authentication failure takes priority over
framing errors (even after `[DONE]`). NEAR non-streaming SSE reassembly
decrypts each delta once for both content and tool-call metadata.

### ACI event priority and generation invalidation

In ACI responses, an encryption or MAC failure takes priority over independent
schema errors in metadata, token counts, or sibling tool calls. Teep validates
protected fields even on error events carrying choices and rejects malformed
events without emitting output or updating session state.

If a Phala Cloud stream fails decryption or authentication after delivery
starts, teep removes the used generation and records its cooldown before
draining or checking the receipt; a later receipt check cannot clear that
cooldown. Standalone receipt failures, keyset changes, and refused sessions
remove the generation without a cooldown so a network cut does not lock out
healthy traffic.

In `authorizationStore`, response authentication failures record the configured
negative-cache cooldown atomically with generation removal (without extending
an existing cooldown or affecting replacement generations). A zero
negative-cache TTL disables this throttle.

### Transport trust and body replay boundaries

A CT failure belongs to the peer whose handshake required it: origin CT
failures (including log-list fetch errors through a proxy) remove origin
authorization, while outer HTTPS forward-proxy CT or TLS failures retain origin
authorization.

Attempts track whether the transport assigned a connection (`GotConn`) rather
than classifying errors by message text or inferring replay safety from EOF.
Encrypted inference requests keep `GetBody == nil` so HTTP/2 negotiation cannot
replay a consumed POST body.

Implementation:
[attempt classification and loop](../../internal/tlsct/inference_retry.go),
[proxy attempts](../../internal/proxy/authorized_inference.go), and
[rejection parsing](../../internal/provider/key_rejection.go).

## Attestation and collateral retrieval

The proxy and standalone verifier construct attestation and collateral clients
via the [attestation client factory](README.md#request-and-response-ownership)
with shared socket admission and independent pools. Intel PCS and AMD KDS
getters delegate retries to that client (at most three attempts on retryable
transport errors and HTTP 5xx, never on `tlsct.ErrConnectionCapacity`).

Separately, NRAS JWT verification re-fetches NVIDIA's JWKS and retries
signature verification once on `jwt.ErrTokenUnverifiable` when the cached JWKS
is not freshly fetched.

### Venice attestation cooldown

HTTP 429 from Venice attestation ends the fetch and applies a 30-to-60-second
cooldown to that provider, model, and authority scope. Teep accepts one
`Retry-After` header (decimal seconds or HTTP date) within 30–60 seconds and
defaults to 30 seconds when absent, repeated, malformed, or out of range.

An active cooldown does not restart on cache hits, never extends a key
lifetime, and never alters inference-failure cooldowns. Standalone `teep
verify` does not wait or retry on HTTP 429.

### Failure scope

The dashboard labels blocked authorizations as `model@authority` (or
`router@authority` for shared-router providers like Tinfoil Cloud). Explore
(`POST /explore/attest`) and inference share the same `authorizationStore` and
cooldowns, returning HTTP 503 with `Retry-After: 1` during cooldown without
starting a new attestation fetch.

Intermediate collateral retries never record a negative entry; only a terminal
failure after bounded retries completes starts cooldown. Concurrent waiters
join one verification, and client cancellation, shared-context cancellation, or
local socket-capacity exhaustion never create negative entries.

Valid authorization stays intact across network I/O errors during inference so
a new connection does not force full attestation while a cache miss still
requires complete verification.

## Recognized provider responses

Key-rejection parsing runs on responses arriving over the authorized TLS
transport. NEAR v3 decryption recovery requires HTTP 400, `application/json`,
and the exact message `Decryption failed` on an E2EE attempt; TLS-only requests
return the envelope as a normal upstream error without invalidating
authorization or retrying.

| Provider | Endpoint under `/v1/` | Required `error.type` |
| --- | --- | --- |
| NEAR direct | `chat/completions`, `embeddings`, `images/generations`, `rerank`, `score` | `bad_request` |
| NEAR cloud v3 | `chat/completions` | `invalid_request_error` |
| NEAR cloud | `embeddings` | `provider_error` |
| NEAR cloud | `images/generations`, `rerank`, `score` | No recognized retry contract |

Tinfoil direct and cloud require HTTP 422, `application/problem+json`, and
problem `type` equal to `urn:ietf:params:ehbp:error:key-config`.

Any `Ehbp-Response-Nonce` header (even empty) excludes a response from
plaintext rejection parsing and sends it through EHBP authentication (multiple
or empty nonces are rejected). Non-2xx EHBP responses without a nonce pass
through as bounded (10 MiB) TLS-authenticated diagnostics without triggering
retry, invalidation, or E2EE confirmation.

For every E2EE request (and for Phala Cloud with or without E2EE), any 2xx
status other than 200 is refused before relay (`unexpected_success_status`),
removes the used generation with a cooldown, and never retries. Without E2EE on
other providers, non-200 2xx statuses relay as upstream failures.

Candidate rejection responses require one `Content-Type` header and strict JSON
decoding within 64 KiB (rejecting duplicate keys at every depth, unknown or
missing fields, invalid JSON, or oversize bodies). Ambiguous envelopes never
invalidate authorization or authorize replay, and teep never regex-scans raw
error strings to expand these contracts.

## NearCloud stale routing key

NearCloud chat (`/v1/chat/completions`) recognizes HTTP 421 with one
`Content-Type: application/json` header and this exact envelope:

```json
{"error":{"type":"provider_error","message":"The encryption key is no longer valid. Please refresh your attestation report and retry.","param":null,"code":null}}
```

`param` and `code` may be absent or null; non-null values fail. The same strict
parsing, duplicate-key checks, encrypted-error exclusion, and 64 KiB limit
apply.

Both E2EE and TLS-only attempts conditionally remove only the generation whose
key they sent. E2EE attempts retry once with a fresh session (reusing a
replacement generation if already published), while TLS-only requests return
HTTP 421 without replay so the next request re-verifies. Stale-key 421 creates
no cooldown and preserves gateway pools whose TLS SPKI remains valid.

Generic image HTTP 404/500 responses and nested stale-key strings do not
trigger replay or invalidation; see
[NEAR limitations](../providers/near/near_attestation.md#nearcloud-model-routing).

## NEAR contract evidence

The recognized rejection envelopes are pinned to these upstream revisions:

- [inference-proxy `43bb027f`](https://github.com/nearai/inference-proxy/tree/43bb027f064b400a0613673e339041e98d7919b3):
  `decrypt_request_fields` maps decryption failures to `AppError::BadRequest`.
- [cloud-api `07798f89`](https://github.com/nearai/cloud-api/tree/07798f899accaf519dae0d572913c86aa31c4622):
  chat HTTP 400 emits `invalid_request_error` and embeddings emits
  `provider_error`; image, rerank, and score pass raw strings.
- [cloud-api `1c8057f3`](https://github.com/nearai/cloud-api/tree/1c8057f3620a77d0aef9f3a16c5711fd2e6ee21c)
  and [`b4b9b804`](https://github.com/nearai/cloud-api/blob/b4b9b804d6f2f6a97336c12a3888b1e5e3be214d/crates/services/src/completions/mod.rs#L1860-L1871):
  missing live routing keys on v3 and v4 chat produce `NoPubKeyProvider` and
  the HTTP 421 stale-key envelope. Only the exact chat 421 envelope permits a
  v4 retry (v3 HTTP 400 errors never retry v4).

Changing a recognized rejection contract requires new upstream evidence and
regression tests in [transport tests](testing.md).

## NearDirect lifetime selection

Retry and invalidation decisions keep the model's selected indexed authority. A
failed SPKI handshake sends no inference bytes and does not replay; the next
full verification uses a fresh attestation pool on that same authority without
triggering rediscovery or affecting other models (see
[NearDirect backend selection](../providers/near/near_attestation.md#neardirect-backend-selection)).

## Chutes E2EE instance failover

Chutes E2EE runs a single failover loop (`inferMaterialPool` /
`runMaterialPoolAttempt`, bounded by `chutesMaxAttempts = 3` total attempts):

- **Material acquisition:** Attempt 0 claims the leader verification's
  single-use `RawAttestation` (at most once via `singleUseMaterial` after
  verifying generation and constant-time `signingKey` match). Later callers and
  failover retries fetch fresh single-use material from `E2EEMaterialFetcher`
  and verify `mat.E2EPubKey` against `value.signingKey` in constant time
  (invalidating the pool and forcing fresh attestation on mismatch).
- **Retryable outcomes (pre-header only):** `chutesRetryableError` retries
  transport errors (excluding `context.Canceled` and
  `tlsct.ErrConnectionCapacity`), retryable body-preparation errors, nil
  responses, HTTP 500/502/503/504, peer-claimed leader material, and pre-header
  `e2ee.ErrDecryptionFailed`. HTTP 4xx statuses and unexpected redirects are
  never retried.
- **Instance demotion and pool invalidation:** Each retryable failure after
  instance selection calls `MarkFailed(chuteID, instanceID)`, drains up to
  10 MiB before closing the response, and rolls back staged headers on
  `downstreamWriter`. Terminal `e2ee.ErrDecryptionFailed` (exhausted attempts
  or post-header failure) or a non-200 2xx status calls `Invalidate(chuteID)`
  and conditionally removes the used authorization generation.

Chutes with `e2ee = false` and standalone `teep verify` make a single attempt
with no retry.

## Venice and NanoGPT

On Venice `near-v4` sealed chat, HTTP 421 JSON with `type:
"invalid_request_error"` and `code: "e2ee_attestation_stale"` conditionally
removes the used authorization generation without retrying automatically.
Venice `v1` defines no stale-key rejection envelope.

Venice (both `e2ee = true` and `e2ee = false`) and NanoGPT make a single
inference attempt in both `teep serve` and `teep verify`. When a NanoGPT E2EE
response fails decryption (`e2ee.ErrDecryptionFailed`) or returns a non-200 2xx
status, teep removes the used generation, records a cooldown, and marks the
scope in `authorizationStore` sticky E2EE failure (`StickyE2EEFailure: true`)
until the next passing verification succeeds.

Implementation:
[proxy attempts](../../internal/proxy/authorized_inference.go),
[Chutes nonce pool](../../internal/provider/chutes/noncepool.go), and
[NRAS JWKS key-rotation retry](../../internal/attestation/nvidia.go).
