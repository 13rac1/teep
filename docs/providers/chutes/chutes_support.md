# Chutes Provider Support

Chutes serves TEE models on a decentralized pool of miner-hosted Intel TDX
CVMs running `sek8s` (Chutes' Kubernetes distribution) with NVIDIA GPUs.
Requests pass through Chutes' platform API (`api.chutes.ai`) with full-body
ML-KEM-768 + ChaCha20-Poly1305 end-to-end encryption (E2EE) to the attested
miner instance.

## Overview and trust boundaries

Chutes separates control-plane and inference traffic across two hosts:

- **Platform API (`https://api.chutes.ai`):** Serves E2EE instance discovery
  (`/e2e/instances/{chute}`), TEE evidence (`/chutes/{chute}/evidence`), and
  encrypted inference invocation (`/e2e/invoke`).
- **LLM gateway (`https://llm.chutes.ai`, `chutes.DefaultLLMBaseURL` and
  `chutes.DefaultModelsBaseURL`):** Serves `/v1/models` for model listing and
  model-name-to-chute-UUID resolution, and handles plaintext inference if E2EE
  is disabled.

Neither `api.chutes.ai` nor `llm.chutes.ai` is attested. Their TLS keys are
not bound to a TEE quote (`tls_key_binding` is skipped and allowed to fail).
With E2EE enabled, teep encrypts the entire request body to the ML-KEM-768
public key bound by the miner instance's TDX quote, so the platform API relays
ciphertext and sees only routing headers (`X-Chute-Id`, `X-Instance-Id`,
`X-E2E-Nonce`, `X-E2E-Stream`, `X-E2E-Path`) and plaintext `usage` SSE events.

What teep independently verifies vs. what remains validator-side only:

| Property | Verification owner | Status in teep |
| --- | --- | --- |
| TDX quote structure, Intel PCK certificate chain, quote signature, debug off, Intel PCS collateral, TCB status | teep | Enforced (`tee_quote_*`, `tee_debug_disabled`, `intel_pcs_collateral`, `tee_tcb_current`, `tee_tcb_not_revoked`) |
| TDX firmware (`MRTD`) and TDX module (`MRSEAM`) | teep | Enforced (`tee_measurement`) against `Sek8sMRTDAllow` and `Sek8sMRSEAMAllow` |
| TDX hardware/boot registers (`RTMR0`–`RTMR2`) | teep | Checked against pinned allowlists; allowed to fail by default (`tee_hardware_config`, `tee_boot_config`) |
| Client nonce and ML-KEM-768 key binding (`REPORTDATA[0:32]`) | teep | Enforced (`tee_reportdata_binding`, `chutes.ReportDataVerifier`) |
| NVIDIA GPU evidence presence and client-bound SPDM requester nonce | teep | Enforced (`nvidia_payload_present`, `nvidia_nonce_client_bound`, `chutes.GPURequesterNonce`) |
| NVIDIA GPU SPDM signature and online NRAS verification | teep | Verified locally and via synthesized EAT to NRAS; allowed to fail by default (`nvidia_signature`, `nvidia_nras_verified`) |
| Full-body ML-KEM-768 + ChaCha20-Poly1305 E2EE | teep | Enforced (`e2ee_capable`, `e2ee_usable`) |
| Container image identity, cosign admission, Sigstore, build transparency log | Chutes validator | Not exposed (`N/A`) |
| Runtime `RTMR3` event log and IMA manifests | Chutes validator | Not exposed (`N/A`) |
| Model weight hashes and GPU-to-CPU binding | Chutes validator / unverified | `measured_model_weights` and `cpu_gpu_chain` fail (allowed by default) |

## Configuration

```toml
[providers.chutes]
base_url = "https://api.chutes.ai"
api_key_env = "CHUTES_API_KEY"
e2ee = true
```

Setting `CHUTES_API_KEY` alone registers the `chutes` provider with
`base_url = "https://api.chutes.ai"` and `e2ee = true` (`applyAPIKeyEnv` in
[`internal/config/config.go`](../../../internal/config/config.go)).

- **`base_url`:** Configures the platform API origin used by `Attester`,
  `Preparer` (`/e2e/invoke`), and `NoncePool`. In `internal/proxy/proxy.go`,
  `ModelLister`, `ModelResolver`, and the non-E2EE inference base URL are fixed
  to `https://llm.chutes.ai` (not overridden by `base_url`).
- **Measurement and factor overrides:** Operators can override measurement
  allowlists under `[providers.chutes.policy]` (or top-level `[policy]`) using
  `mrtd_allow`, `mrseam_allow`, `rtmr0_allow`, `rtmr1_allow`, `rtmr2_allow`,
  and `rtmr3_allow`, and can override allowed-to-fail factors per provider with
  `allow_fail` under `[providers.chutes]` (or globally with top-level
  `allow_fail` or `[policy].allow_fail`)
  ([`internal/config/config.go`](../../../internal/config/config.go)).
- **Timeouts and pool constants:** Attestation fetches use
  `config.AttestationTimeout` (45 seconds, sized for Chutes' multi-GPU evidence
  endpoint). Nonce pool TTL bounds (`defaultTTLSeconds = 55`,
  `maxTTLSeconds = 300`, `rejectTTLSeconds = 3600`, `safetyMargin = 5` in
  [`internal/provider/chutes/noncepool.go`](../../../internal/provider/chutes/noncepool.go)),
  retry limits (`chutesMaxAttempts = 3` in
  [`internal/proxy/proxy.go`](../../../internal/proxy/proxy.go)), and model-map
  TTL (`modelMapTTL = 5 * time.Minute` in
  [`internal/provider/chutes/resolve.go`](../../../internal/provider/chutes/resolve.go))
  are fixed in code and have no TOML settings.

## Supported endpoints and routing

See [API support — Chutes](../../api_support.md#chutes) for the cross-provider
endpoint and E2EE matrices.

- **Supported inference endpoints:** `POST /v1/chat/completions` (streaming and
  non-streaming) and `POST /v1/embeddings` (`internal/proxy/proxy.go` and
  `E2EE.CoversE2EE` in
  [`internal/provider/chutes/e2ee.go`](../../../internal/provider/chutes/e2ee.go)).
  Both endpoints are covered by Chutes full-body E2EE. Other OpenAI inference
  endpoints return HTTP 400.
- **Model listing (`ModelLister` in
  [`internal/provider/chutes/models.go`](../../../internal/provider/chutes/models.go)):**
  Fetches `GET https://llm.chutes.ai/v1/models` with
  `Authorization: Bearer <api_key>`, bounded to `modelsMaxBody` (1 MiB). Each
  entry is decoded with `jsonstrict.UnmarshalWarn` into `chutesModelEntry`.
  Only entries with `confidential_compute: true` are returned, preserving all
  upstream JSON fields. The proxy rewrites each `id` to `chutes:<id>` and adds
  the `teep` E2EE metadata object.
- **Model-to-chute resolution (`ModelResolver` in
  [`internal/provider/chutes/resolve.go`](../../../internal/provider/chutes/resolve.go)):**
  Chutes' E2EE and attestation endpoints take a chute UUID. If the requested
  model string matches a 36-character `8-4-4-4-12` hex UUID (`looksLikeUUID`),
  `Resolve` returns it unchanged. Otherwise `Resolve` consults the cached
  `id -> chute_id` map from `GET https://llm.chutes.ai/v1/models` (1 MiB limit,
  5-minute TTL). If a model name is absent from a non-expired map, `Resolve`
  forces one refresh before returning an error. `Attester` and `NoncePool`
  share the same `ModelResolver` (`attester.Resolver()` in
  `internal/proxy/proxy.go`).
- **Request targeting and headers (`Preparer.PrepareRequest` in
  [`internal/provider/chutes/chutes.go`](../../../internal/provider/chutes/chutes.go)):**
  Sets `Authorization: Bearer <api_key>` on every request. When E2EE is active
  (`meta != nil`), `PrepareRequest` requires a non-empty `path`, sets
  `Content-Type: application/octet-stream`, sets the routing and E2EE headers
  (`X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`, `X-E2E-Stream`, `X-E2E-Path`),
  and rewrites both `req.URL` and `req.Host` to `{apiBaseURL}/e2e/invoke`.

## Unreliable provider pools, candidate selection, nonce pool, and failover

Chutes runs each chute across a changing pool of miner-hosted instances.
Instances join, leave, fail, or stop responding between API calls, and
individual instances can fail decryption or return HTTP 5xx while other
instances of the same chute remain healthy. teep handles this across three
layers: candidate selection during attestation, per-chute nonce pooling with
failure deprioritization, and nested pre-header failover loops.

### Candidate selection during attestation

`Attester.FetchAttestation`
([`internal/provider/chutes/chutes.go`](../../../internal/provider/chutes/chutes.go))
executes two sequential requests:

1. `GET {base_url}/e2e/instances/{chute}` (2 MiB body limit, max 256
   instances).
2. `GET {base_url}/chutes/{chute}/evidence?nonce={hex}` (16 MiB body limit,
   max 256 evidence entries, max 64 GPU evidence entries per instance).

`ParseAttestationResponse` indexes `/e2e/instances/{chute}` by `instance_id`
and scans `ar.Evidence` in order. It skips any evidence entry whose
`instance_id` is absent from the instances list (tolerating fleet churn between
the two calls), has an empty `e2e_pubkey`, or has zero `nonces`. It selects the
first complete match, sets `CandidatesAvail = len(ar.Evidence)` and
`CandidatesEval = skipped + 1`, and sets `raw.E2ENonce = matchedInst.Nonces[0]`.
If no evidence entry matches a complete instance, `ParseAttestationResponse`
fails closed with an error.

Instances in `failed_instance_ids` and `excluded_instance_ids` carry no
evidence in the response. On the direct Chutes path, `ParseAttestationResponse`
logs `len(ar.FailedInstanceIDs)` at debug level and selects from `ar.Evidence`.
On the NanoGPT relay path, `ParseEvidence` requires both lists to be present,
bounds `len(ar.Evidence)` to `maxEntries` (64) and bounds
`len(failed_instance_ids) + len(excluded_instance_ids)` separately to
`maxEntries` (64), rejects empty or duplicate instance IDs across `evidence`,
`failed_instance_ids`, and `excluded_instance_ids` (`checkInstanceIDs`), and
logs non-empty lists at warn level.

### Nonce pool mechanics

`NoncePool`
([`internal/provider/chutes/noncepool.go`](../../../internal/provider/chutes/noncepool.go))
caches `/e2e/instances/{chute}` responses per chute UUID so subsequent E2EE
requests can obtain a fresh single-use nonce without repeating the full
two-step attestation fetch.

- **Concurrency and deduplication:** Pool state (`pools`, `failures`) is
  protected by `sync.Mutex`. Refreshes run through a `singleflight.Group`
  keyed by chute UUID, preventing thundering herds on one chute while allowing
  unrelated chutes to refresh in parallel.
- **TTL handling (`doRefresh`):** Reads `nonce_expires_in` from the response.
  Values `<= 0` default to `defaultTTLSeconds` (55s). Values above
  `rejectTTLSeconds` (3600s) fail closed. Values above `maxTTLSeconds` (300s)
  are clamped to 300s. When `ttl > safetyMargin*2` (10s), `doRefresh` subtracts
  `safetyMargin` (5s) so teep stops using a batch before upstream expiry.
- **Filtering and bounds:** Rejects empty instance lists or lists exceeding
  `maxInstances` (256), drops instances without both `e2e_pubkey` and at least
  one nonce, and fails if no E2EE-capable instances remain. If
  `FetchAttestationJSON` fails, `doRefresh` omits the underlying error to avoid
  leaking single-use nonces from a truncated HTTP response body.
- **Single-use consumption and health preference (`take`):** Under `mu`,
  `take` discards the cached `chutePool` if `time.Now().After(pool.expiresAt)`.
  Among instances with remaining nonces, `take` selects the instance with the
  fewest recorded failures in `failures[chuteID][instanceID]`, pops
  `inst.nonces[0]` atomically, and returns it as `provider.E2EEMaterial`. When
  all nonces in a `chutePool` are consumed, `take` deletes the pool entry and
  `Take` triggers `doRefresh`.
- **Failure recording and invalidation:** `MarkFailed(chuteID, instanceID)`
  increments `failures[chuteID][instanceID]` without removing the instance, so
  it can still be selected if it recovers or is the only instance with nonces.
  `Invalidate(chuteID)` deletes both `pools[chuteID]` and `failures[chuteID]`.

### Attestation binding on the nonce-pool fast path

Chutes sets `prov.SkipSigningKeyCache = true` in `internal/proxy/proxy.go`
because each E2EE request requires a fresh single-use `E2ENonce` and
`InstanceID`, not only a cached public key. However, `publishReport`
([`internal/proxy/report_verification.go`](../../../internal/proxy/report_verification.go))
still stores the REPORTDATA-verified `raw.SigningKey` in `s.signingKeyCache`
under `s.reportMu` when a report passes enforcement and
`ReportDataBindingPassed()` is true.

On a report cache hit (`freshRaw == nil`), `buildUpstreamBody`
([`internal/proxy/proxy.go`](../../../internal/proxy/proxy.go)) binds the nonce
pool to the verified attestation:

1. Checks `s.currentSigningKey(key)`. If the signing key cache is cold, it
   skips the nonce pool (avoiding wasted nonces) and runs `s.loadSigningKey`
   for full attestation verification.
2. If a verified signing key is cached, it calls
   `NoncePool.FetchE2EEMaterial(ctx, upstreamModel)` and compares
   `mat.E2EPubKey` against `cachedKey` using `subtle.ConstantTimeCompare`.
3. If the keys match, the request uses the pool's `InstanceID`, `E2EPubKey`,
   `E2ENonce`, and `ChuteID` under the cached report publication.
4. **Key-mismatch failover edge case:** If `mat.E2EPubKey` differs from
   `cachedKey` (for example, because `MarkFailed` shifted selection to a
   different miner instance with its own ML-KEM-768 key, or because an instance
   restarted), `buildUpstreamBody` calls `NoncePool.Invalidate(mat.ChuteID)`,
   records `stale = current`, and falls through to `s.loadSigningKey`.
   `loadSigningKey` deletes the stale cached key (only if `stale.publication`
   is still current) and runs a full verification to attest the new key.
5. **Concurrent flight edge case:** If `loadSigningKey` joins a shared
   `loadReport` flight whose single-use `raw` material was already claimed by
   another request or superseded by a newer publication, `SkipSigningKeyCache`
   prevents reusing the bare key without an instance and nonce; `loadSigningKey`
   returns `"verified E2EE material went to another request"`. That error is
   retryable in `doUpstreamRoundtrip`, whose next attempt draws fresh material
   from the nonce pool.

### Request-time failover, retries, and cache invalidation

Chutes uses the report-cache relay path (`relayWithRetry` and
`doUpstreamRoundtrip` in
[`internal/proxy/proxy.go`](../../../internal/proxy/proxy.go)), not the shared
TLS-binding authorized-inference loop. See the
[transport reference](../../transport/README.md) and
[inference retry contracts](../../transport/retries.md#chutes-e2ee-instance-failover)
for the complete cross-provider matrix.

Failover is active only when `isChutesE2EE(prov, ar.E2EEActive)` is true
(`e2eeActive && prov.E2EEMaterialFetcher != nil && prov.SkipSigningKeyCache`).
When E2EE is disabled, both loops run once (no retry). Standalone
`teep verify` sends a single E2EE probe without retry.

When Chutes E2EE is active, two nested loops run, each bounded by
`chutesMaxAttempts = 3`:

1. **Inner roundtrip loop (`doUpstreamRoundtrip`, up to 3 attempts):**
   - Clears `freshRaw = nil` on `attempt > 0` so retries take a new nonce and
     instance from `NoncePool` rather than reusing the initial attestation's
     single-use nonce.
   - `chutesRetryableError(err, resp)` marks transport errors (excluding
     `context.Canceled` and `tlsct.ErrConnectionCapacity`), a `nil` response,
     retryable E2EE body-build errors, and HTTP 500, 502, 503, and 504 as
     retryable. HTTP 4xx statuses (including 401, 403, and 429) are not
     retried; Chutes rate limits (429) are account-level rather than
     instance-level.
   - On a retryable failure after an instance was selected, calls
     `NoncePool.MarkFailed(ub.ChuteID, ub.InstanceID)` (even on the final
     attempt), zeroes the E2EE session, drains (up to 10 MiB) and closes any
     response body, and tries again. Retryable body-build errors retry without
     calling `MarkFailed` because `buildUpstreamBody` returns no instance ID on
     error.
2. **Outer relay loop (`relayWithRetry`, up to 3 attempts while no response
   headers have been sent to the client):**
   - Clears `attemptRaw = nil` on `relayAttempt > 0`.
   - Retries before headers on:
     - Any `doUpstreamRoundtrip` error other than `tlsct.ErrConnectionCapacity`
       (including body-build errors, upstream redirects, and exhausted inner
       transport retries). Because the loops nest, persistent pre-header
       transport failures can make up to 9 upstream attempts (3 outer × 3
       inner), bounded by the caller context and per-attempt timeout. A
       persistent HTTP 5xx returns the response without error after 3 inner
       attempts and is forwarded to the client with no outer retry (3 attempts
       total).
     - Missing E2EE session (`meta != nil && meta.Session == nil`).
     - `e2ee.ErrDecryptionFailed` from `RelayStreamChutes` or
       `RelayNonStreamChutes`. Calls `MarkFailed(ur.Meta.ChuteID, ur.Meta.InstanceID)`
       before retrying. Both Chutes relay functions delay writing HTTP response
       headers until the first chunk (streaming) or full blob (non-streaming)
       decrypts, so `e2e_init` failures, pre-content `e2e_error` events, and
       blob decryption errors can fail over to another instance before response
       headers are sent.
   - **Unchecked 2xx status (`refuseUncheckedRelaySuccess`):** Any 2xx status
     other than HTTP 200 is refused immediately with `errUncheckedSuccess`
     (which wraps `e2ee.ErrDecryptionFailed`), with no retry, and ends the
     publication.
   - **Cache invalidation (`handleE2EEDecryptionFailure`):** Runs only when
     `e2ee.ErrDecryptionFailed` exhausts outer attempts or occurs after headers
     were sent, or when `refuseUncheckedRelaySuccess` refuses a non-200 2xx
     status. It calls `NoncePool.Invalidate(lastChuteID)` and, if
     `ar.Publication` still matches `s.reportPubs[key]` under `s.reportMu`,
     deletes the cached report and signing key and increments
     `s.reportEpochs[key]` (`invalidateReportLocked`). Unlike Venice and
     NanoGPT, Chutes does not set `s.e2eeFailed`, because decryption errors can
     be isolated to a single miner instance. Exhausting roundtrip transport
     errors does not invalidate the nonce pool.

## Attestation evidence and cryptographic binding

- **Endpoints (`internal/provider/chutes/chutes.go`):**
  - `GET /e2e/instances/{chute}` returns `instances[]` (`instance_id`,
    `e2e_pubkey`, `nonces[]`), `nonce_expires_in`, and `nonce_expires_at`.
  - `GET /chutes/{chute}/evidence?nonce=<64-hex>` returns `evidence[]`
    (`quote` as base64 TDX quote, `gpu_evidence`, `instance_id`, `certificate`,
    and optional `tee_type`, `attested_body`, `signature`),
    `failed_instance_ids`, and optional `excluded_instance_ids`.
- **`REPORTDATA` binding (`ReportDataVerifier` in
  [`internal/provider/chutes/reportdata.go`](../../../internal/provider/chutes/reportdata.go)):**
  Computes `SHA256(nonce.Hex() + raw.SigningKey)` using the client-generated
  nonce (never the server-supplied `raw.Nonce`) and compares it in constant
  time against `REPORTDATA[0:32]`. Refuses an empty `raw.SigningKey`, refuses a
  contradictory `NonceSourceNotEchoed` paired with a non-empty `raw.Nonce`, and
  requires a constant-time nonce match whenever
  `raw.NonceSource != NonceSourceNotEchoed`.
- **GPU requester nonce (`chutes.GPURequesterNonce` in
  [`internal/provider/chutes/reportdata.go`](../../../internal/provider/chutes/reportdata.go)):**
  Computes the same `SHA256(nonce.Hex() + e2ePubKey)` 32-byte digest and
  refuses an empty `e2ePubKey`. Both `internal/verify/attest.go` and
  `internal/proxy/proxy.go` pass this requester nonce to
  `attestation.VerifyNVIDIAGPUDirect` (local SPDM verification) and to
  `attestation.GPUEvidenceToEAT` for online NRAS verification.
- **No echoed nonce:** Chutes' evidence response echoes no top-level nonce
  (`raw.NonceSource = attestation.NonceSourceNotEchoed`). In
  `internal/attestation/report.go`, `evalNonceMatch` reports `nonce_match` as
  `Fail` with detail `"no echoed nonce; freshness rests on tee_reportdata_binding"`.
  Freshness is enforced by `tee_reportdata_binding` and
  `nvidia_nonce_client_bound`.
- **`attested_body` and `signature` across paths:**
  - Chutes publishes no public key for the `signature` field on `attested_body`,
    so teep does not verify `signature` on any path.
  - **Direct Chutes path (`ParseAttestationResponse`):** Accepts the optional
    `tee_type`, `attested_body`, `signature`, and `excluded_instance_ids`
    members without running `checkAttestedBody`; freshness and key binding rest
    on `REPORTDATA` and the GPU requester nonce. Unknown and missing JSON
    members are logged via `jsonstrict.UnmarshalWarn` and reported in
    `response_schema`; case-folded alias keys are refused.
  - **Phala Cloud attested sessions (`ParseInstanceAttestation`) and NanoGPT
    Chutes relay (`ParseEvidence`):** Require `excluded_instance_ids` and run
    `checkAttestedBody`, which checks that `tee_type == "tdx"`, `signature` is
    non-empty, `attested_body` decodes strictly to `attestedBody`, exactly one
    of `evidence.tdx_quote` or `evidence.quote` equals the entry's `quote` in
    constant time, and `nonce` equals the request nonce in constant time.
    Without signature verification, `attested_body` does not prove freshness.
    On NanoGPT, `e2e_pubkey` is absent, so `ParseEvidence` sets
    `NonceSourceAttestedBody` (`"nonce stated in an unverified body; no quote binds it"`),
    and `signing_key_present`, `e2ee_capable`, `tee_reportdata_binding`, and
    `nvidia_nonce_client_bound` fail, blocking requests (see
    [NanoGPT Chutes Evidence](../../attestation_gaps/nanogpt_chutes_evidence.md)).

## TLS and end-to-end encryption (E2EE)

- **TLS:** All outbound connections (attestation, `/v1/models`, nonce pool, and
  inference) enforce TLS 1.3, WebPKI, and Certificate Transparency
  (`config.NewAttestationClient` and proxy transport). Chutes does not use
  TLS-SPKI binding (`UsesTLSBinding = false`).
- **E2EE scheme (`internal/e2ee/chutes.go`, `internal/e2ee/relay_chutes.go`,
  `internal/provider/chutes/e2ee.go`):**
  - **Key encapsulation:** Post-quantum ML-KEM-768 (`crypto/mlkem`). The
    attested instance public key is 1184 bytes (base64 in `e2e_pubkey`). teep
    generates a fresh ephemeral ML-KEM-768 key pair (`ChutesSession`) per
    request.
  - **Request encryption (`EncryptChatRequestChutes`):** Encapsulates to the
    instance's attested ML-KEM-768 public key (`sharedSecret`, 1088-byte
    `kemCiphertext`), derives a 32-byte `requestKey` with HKDF-SHA256
    (`salt = kemCiphertext[:16]`, `info = "e2e-req-v1"`), injects
    `"e2e_response_pk": "<base64 client ephemeral encap key>"` into the JSON
    body, gzips the enriched JSON, generates a 12-byte random nonce from
    `crypto/rand`, and encrypts with ChaCha20-Poly1305 (no AAD). Wire format:
    `kemCiphertext(1088) || nonce(12) || ciphertext || tag(16)`, sent as
    `Content-Type: application/octet-stream` to `POST /e2e/invoke`.
  - **Streaming response decryption (`RelayStreamChutes`):** Reads SSE `data:`
    JSON events containing `e2e_init`, `e2e`, `usage`, or `e2e_error`, ending
    with `data: [DONE]`. `e2e_init` carries a base64 1088-byte ML-KEM-768
    ciphertext encapsulated to `e2e_response_pk`; teep decapsulates and derives
    the 32-byte `streamKey` with HKDF-SHA256 (`salt = ct[:16]`,
    `info = "e2e-stream-v1"`). Each `e2e` event carries base64
    `nonce(12) || ciphertext || tag(16)` decrypted with ChaCha20-Poly1305
    (stream chunks are not gzipped) and written as plaintext SSE to the client.
    An `e2e` event before `e2e_init`, an unparseable event, or an `e2e_error`
    event fails with `e2ee.ErrDecryptionFailed`. Plaintext `usage` events are
    parsed only for `completion_tokens` throughput stats.
  - **Non-streaming response decryption (`RelayNonStreamChutes` /
    `DecryptResponseBlobChutes`):** Reads up to 10 MiB of
    `kemCiphertext(1088) || nonce(12) || ciphertext || tag(16)`, decapsulates
    with the client's ephemeral key, derives `responseKey` with HKDF-SHA256
    (`salt = ct[:16]`, `info = "e2e-resp-v1"`), decrypts ChaCha20-Poly1305, and
    gunzips (bounded to 10 MiB decompressed).
  - **Key cleanup (`ChutesSession.Zero`):** Clears `RequestCiphertext` and nils
    all key references; Go's `crypto/mlkem` does not expose in-place zeroing of
    decapsulation key bytes.
  - **Standalone probe (`testE2EEChutes` in
    [`internal/verify/e2ee.go`](../../../internal/verify/e2ee.go)):** Sends a
    single streaming chat request to `{base_url}/e2e/invoke` with
    `Connection: close`, requires `e2e_init` and at least one decrypted `e2e`
    chunk with valid JSON (or `[DONE]` / empty separator), and records
    cleartext `usage` counts and non-standard response headers in the factor
    detail.

## Measurement pins, factor enforcement, and applicability

### Measurement pins

Hardware measurement defaults are coded in
[`internal/provider/chutes/policy.go`](../../../internal/provider/chutes/policy.go)
and registered in
[`internal/defaults/defaults.go`](../../../internal/defaults/defaults.go). See
[measurement allowlists](../../measurement_allowlists.md#sek8s-chutes--mrtd-and-rtmr0-2)
for the update procedure and full register tables.

- **`MRSEAM` (`Sek8sMRSEAMAllow`, enforced via `tee_measurement`):** Extends
  `attestation.DstackBaseMeasurementPolicy().MRSeamAllow` (backed by
  `dstackMRSEAMAllow` in
  [`internal/attestation/dstack_defaults.go`](../../../internal/attestation/dstack_defaults.go))
  with six Chutes-only Intel TDX module hashes from Intel's published table
  (`1.5.06`, `1.5.28`, `1.5.34` on Sapphire/Emerald Rapids; `2.0.12`, `2.0.14`,
  `2.0.16` on Granite Rapids). These versions are allowed only for `chutes` and
  the Chutes sessions of `phalacloud`.
- **`MRTD` (`Sek8sMRTDAllow`, enforced via `tee_measurement`):** Two `sek8s`
  OVMF measurements:
  - `sek8s` `1.3.0`: `ddc6efcdd2309e10…`
  - `sek8s` `1.3.1`, `1.4.0`, and `1.4.1`: `261ce538b435e2d0…`
- **`RTMR0`–`RTMR2` (`DefaultMeasurementPolicy`, allowed to fail by default):**
  Pinned from captured Chutes quotes and NEAR's reviewed mirror
  (`nearai/cloud-api@8e708a64`, `chutes_golden_measurements.json`) of Chutes'
  unsigned measurement feed:
  - `RTMR0` (`tee_hardware_config`): 17 hardware rows (6 for `sek8s` `1.3.0`,
    11 for `1.4.0`/`1.4.1`) covering `8×H200`, `8×B200`, `8×B300`, and
    `8×RTX PRO 6000`.
  - `RTMR1` (`tee_boot_config`): 2 kernel+initramfs measurements (`sek8s`
    `1.3.0`, and `1.4.0`/`1.4.1`).
  - `RTMR2` (`tee_boot_config`): 3 kernel command-line measurements (`sek8s`
    `1.3.0`, `1.4.0`, and `1.4.1`).
  - `RTMR3`: `nil` (runtime IMA; validator-side only).
- **Trust limit and observed fleet drift:** Pinned `MRTD` and `RTMR0`–`RTMR2`
  values are observer-captured rather than independently reproduced from
  `chutesai/sek8s`, and values recorded via `--update-config` are only as
  trustworthy as the live deployment at capture time. In a fleet run on
  2026-11-14 across 11 models, `tee_boot_config` failed on 8 of 11 models (all
  on RTMR2 `e1de99043052f3e1…`), `tee_hardware_config` failed on 2 of 11
  models, and all 11 reported MRTD `261ce538…` (shared by `1.3.1`, `1.4.0`, and
  `1.4.1`; the current pins hold no `1.3.1` RTMR rows). Both RTMR factors are
  allowed to fail, so teep reported these hosts without blocking them.

### Factor enforcement and applicability

The default allow-fail list is `attestation.ChutesDefaultAllowFail`
([`internal/attestation/report.go`](../../../internal/attestation/report.go)),
and inapplicable factors are defined in `chutes.InapplicableFactors`
([`internal/provider/chutes/applicability.go`](../../../internal/provider/chutes/applicability.go)).

| Category | Factors | Notes / exact detail strings |
| --- | --- | --- |
| **Enforced** | `tee_quote_present`, `tee_quote_structure`, `tee_cert_chain`, `tee_quote_signature`, `tee_debug_disabled`, `tee_measurement`, `intel_pcs_collateral`, `tee_tcb_current`, `tee_tcb_not_revoked`, `signing_key_present`, `tee_reportdata_binding`, `nvidia_payload_present`, `nvidia_nonce_client_bound`, `nvidia_claims`, `e2ee_capable`, `e2ee_usable` | `intel_pcs_collateral`, `tee_tcb_current`, and `tee_tcb_not_revoked` skip in `--offline` mode. `e2ee_usable` is verified by the probe in `teep verify` and at request time in `teep serve`. `nvidia_claims` reports `N/A` (`"SPDM evidence carries no claims; the measurements are compared by NRAS (nvidia_nras_verified)"`) only when SPDM verification passes, and fails (`"NVIDIA evidence was not verified; claims not checked"`) — blocking requests — if GPU verification fails. |
| **Allowed to fail (`ChutesDefaultAllowFail`)** | `nonce_match`, `tee_hardware_config`, `tee_boot_config`, `nvidia_signature`, `nvidia_nras_verified`, `tls_key_binding`, `cpu_gpu_chain`, `measured_model_weights`, `component_recognition`, `cpu_id_registry`, `response_schema` | `nonce_match` fails with `"no echoed nonce; freshness rests on tee_reportdata_binding"`. `tls_key_binding` is `Skip`. `component_recognition` is also in `InapplicableFactors` and reports `N/A`. `nvidia_signature` is allowed-to-fail in `ChutesDefaultAllowFail`, though an `nvidia_signature` failure still blocks requests through enforced `nvidia_claims` (`evalNvidiaClaims` in `internal/attestation/report.go`). |
| **Not applicable (`N/A`)** | `compose_binding` | `"Chutes uses cosign image admission + IMA, not docker-compose"` |
| | `build_transparency_log`, `component_recognition`, `provider_signer_recognition`, `component_signature_recognition` | `"Chutes supply chain verification is validator-side only"` |
| | `sigstore_verification` | `"Chutes cosign verification is validator-side only"` |
| | `event_log_integrity` | `"Chutes RTMR verification is validator-side; event log not exposed"` |
| | `sigstore_code_verified` | `"Sigstore code verification is Tinfoil-specific"` |
| | `nvswitch_binding` | `"NVSwitch fabric verification is Tinfoil-specific"` |

## Known limitations and attestation gaps

- **sek8s workload, boot, and supply-chain gaps:** Chutes does not expose
  container image digests, cosign metadata, `RTMR3` event logs, or IMA
  manifests, and `sek8s` measurements are not independently reproducible from
  source. See [sek8s Integrity Analysis](../../attestation_gaps/sek8s_integrity.md).
- **Model weight identity:** Chutes exposes no model weight hashes;
  `measured_model_weights` fails (`"no model weight hashes"`). See
  [Model Weight Integrity](../../attestation_gaps/model_weights.md).
- **GPU-to-CPU binding:** teep verifies that GPU evidence answers the same
  client-bound digest as `REPORTDATA[0:32]`, but cannot verify `expected_gpus`
  or `gpu_count` from `TeeMeasurementConfig`. See
  [GPU-to-CPU Binding](../../attestation_gaps/gpu_cpu_binding.md).
- **Relayed Chutes evidence without `e2e_pubkey`:** When NanoGPT relays Chutes
  evidence without `/e2e/instances`, teep cannot verify `REPORTDATA` binding or
  the GPU requester nonce and blocks requests. See
  [NanoGPT Chutes Evidence](../../attestation_gaps/nanogpt_chutes_evidence.md).
- **Unverified `attested_body` signature:** Chutes publishes no signing key for
  `attested_body.signature`, so teep does not verify it.
- **Unattested relay TLS:** `api.chutes.ai` and `llm.chutes.ai` use WebPKI + CT
  TLS without attestation binding. Disabling E2EE (`e2ee = false`) sends
  plaintext prompts to `llm.chutes.ai`.

## Test coverage

- **Provider parsing, attester, and preparer:**
  [`internal/provider/chutes/chutes_test.go`](../../../internal/provider/chutes/chutes_test.go)
  (candidate matching, fleet-churn skipping, size and entry bounds, two-step
  fetch, `Preparer` header injection and `/e2e/invoke` URL rewriting,
  `SetClient` sharing with `ModelResolver`);
  [`internal/provider/chutes/evidence_test.go`](../../../internal/provider/chutes/evidence_test.go)
  (`ParseEvidence`, `ParseInstanceAttestation`, `checkAttestedBody`,
  `failed_instance_ids` / `excluded_instance_ids` validation);
  [`internal/provider/chutes/alias_test.go`](../../../internal/provider/chutes/alias_test.go)
  (`TestParseAttestationResponseRefusesFoldedAlias`);
  [`internal/provider/chutes/fuzz_test.go`](../../../internal/provider/chutes/fuzz_test.go)
  (`FuzzParseAttestationResponse`).
- **Nonce pool:**
  [`internal/provider/chutes/noncepool_test.go`](../../../internal/provider/chutes/noncepool_test.go)
  (`TestNoncePool_Take`, `TestNoncePool_PrefersHealthyInstances`,
  `TestNoncePool_ExpiresNonces`, `TestNoncePool_Invalidate`,
  `TestNoncePool_ConcurrentTake`, nil-argument panics).
- **Cryptographic binding and GPU requester nonce:**
  [`internal/provider/chutes/reportdata_test.go`](../../../internal/provider/chutes/reportdata_test.go)
  and [`internal/provider/chutes/gpu_nonce_test.go`](../../../internal/provider/chutes/gpu_nonce_test.go).
- **Measurement policy and applicability:**
  [`internal/provider/chutes/policy_test.go`](../../../internal/provider/chutes/policy_test.go)
  (MRSEAM extension isolation, MRTD/RTMR0–2 SHA-384 checks, sek8s 1.3.0 and
  1.4.1 acceptance, defensive map copies, `InapplicableFactors`).
- **Model listing and resolution:**
  [`internal/provider/chutes/models_test.go`](../../../internal/provider/chutes/models_test.go)
  and [`internal/provider/chutes/resolve_test.go`](../../../internal/provider/chutes/resolve_test.go).
- **E2EE encryption and relay:**
  [`internal/provider/chutes/e2ee_test.go`](../../../internal/provider/chutes/e2ee_test.go),
  [`internal/e2ee/chutes_test.go`](../../../internal/e2ee/chutes_test.go)
  (ML-KEM-768 encapsulation/decapsulation, HKDF key derivation, ChaCha20-Poly1305
  payload and stream decryption, key zeroing), and
  [`internal/e2ee/relay_chutes_test.go`](../../../internal/e2ee/relay_chutes_test.go)
  (streaming and non-streaming relay, `e2e_init`/`e2e`/`usage`/`e2e_error`,
  pre-header error suppression for failover).
- **Proxy failover, nonce-pool binding, and GPU claims:**
  `TestNoncePoolAccept`, `TestNoncePoolReject_ColdSigningKeyCache`,
  `TestNoncePoolMismatch_Invalidate`, `TestChutesRetry_FailoverOnUpstream502`,
  `TestChutesRetry_NoRetryOnSuccess`, `TestChutesRetry_AllAttemptsFail`, and
  `TestChutesRetryableError` in
  [`internal/proxy/proxy_test.go`](../../../internal/proxy/proxy_test.go);
  [`internal/proxy/nvidia_claims_test.go`](../../../internal/proxy/nvidia_claims_test.go);
  [`internal/proxy/nvidia_chutes_test.go`](../../../internal/proxy/nvidia_chutes_test.go)
  (`TestVerifyNVIDIAChutesGPUEvidence` on the proxy path).
- **Verifier factory and captured GPU evidence:**
  [`internal/verify/factory_test.go`](../../../internal/verify/factory_test.go),
  [`internal/verify/nvidia_chutes_test.go`](../../../internal/verify/nvidia_chutes_test.go)
  (`TestVerifyNVIDIAChutesGPUEvidence`), and
  [`internal/verify/chutes_capture_test.go`](../../../internal/verify/chutes_capture_test.go)
  (offline replay of `chutes_chutes` through `verify` with no-dial assertion).
- **Integration replay:**
  `TestIntegration_Chutes_Fixture` in
  [`internal/integration/chutes_test.go`](../../../internal/integration/chutes_test.go)
  (full offline replay of captured `chutes_chutes` fixture with production
  `ChutesDefaultAllowFail` and `InapplicableFactors`).
