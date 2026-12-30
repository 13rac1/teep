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
ciphertext and sees the `Authorization` header (`Preparer.PrepareRequest`),
routing headers (`X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`, `X-E2E-Stream`,
`X-E2E-Path`), plaintext `usage` SSE events on streaming responses, and
plaintext `usage` fields inside the non-streaming response envelope from the
instance (`api/e2e/router.py` at `chutesai/chutes-api@3b5609f4`).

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
  `Preparer` (`/e2e/invoke`), and `NoncePool`. `ModelResolver` is fixed to
  `https://llm.chutes.ai` in `chutes.NewAttester`, and `ModelLister` and the
  non-E2EE inference base URL are fixed to `https://llm.chutes.ai` in
  `internal/provider/registry/registry.go` (none are overridden by `base_url`).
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
  `Authorization: Bearer <api_key>`, bounded to 1 MiB by
  `provider.FetchModelCatalog`. Each entry is decoded with
  `jsonstrict.UnmarshalWarn` into `chutesModelEntry` and checked by the shared
  entry validator (non-empty unique `id`, valid `8-4-4-4-12` hex UUID for any
  non-empty `chute_id`, and non-empty `chute_id` required when
  `confidential_compute: true`). Only entries with `confidential_compute: true`
  are returned, preserving all upstream JSON fields. The proxy rewrites each
  `id` to `chutes:<id>` and adds the `teep` E2EE metadata object.
- **Model-to-chute resolution (`ModelResolver` in
  [`internal/provider/chutes/resolve.go`](../../../internal/provider/chutes/resolve.go)):**
  Chutes' E2EE and attestation endpoints take a chute UUID. If the requested
  model string is a 36-character `8-4-4-4-12` hex UUID (`looksLikeUUID`),
  `Resolve` returns it unchanged. Otherwise `Resolve` consults the cached
  `id -> chute_id` map from `GET https://llm.chutes.ai/v1/models` (1 MiB limit,
  5-minute TTL) using the same shared catalog entry validation as `ModelLister`.
  If a model name is absent from a non-expired map, `Resolve` forces one refresh
  before returning an error. `Attester` and `NoncePool` share the same
  `ModelResolver` (`attester.Resolver()` in
  `internal/provider/registry/registry.go`).
- **Request targeting and headers (`Preparer.PrepareRequest` in
  [`internal/provider/chutes/chutes.go`](../../../internal/provider/chutes/chutes.go)):**
  Sets `Authorization: Bearer <api_key>` on every request. When E2EE is active
  (`meta != nil`), `PrepareRequest` requires a non-empty `path`, sets
  `Content-Type: application/octet-stream`, sets the routing and E2EE headers
  (`X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`, `X-E2E-Stream`, `X-E2E-Path`),
  and rewrites both `req.URL` and `req.Host` to `{apiBaseURL}/e2e/invoke`.

A successful stream confirms `e2ee_usable` only after teep authenticates
at least one encrypted chunk. Plaintext usage data, an end marker or
the end of the connection alone cannot confirm encryption. Such a stream
leaves the [response check](../../api_support.md#response-checks) pending.

## Unreliable provider pools, candidate selection, nonce pool, and failover

Chutes runs each chute across a changing pool of miner-hosted instances.
Instances join, leave, fail, or stop responding between API calls, and
individual instances can fail decryption or return HTTP 5xx while other
instances of the same chute remain healthy. teep handles this across four
layers: transport retries (`config.RetryTransport`, which retries HTTP 5xx
responses and network errors up to 3 attempts for attestation, nonce-pool, and
model-list requests), candidate selection during attestation, per-chute nonce
pooling with failure deprioritization, and nested pre-header failover loops.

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
evidence in the response (`ParseEvidence` notes that the meaning of
`failed_instance_ids` and `excluded_instance_ids` is assumed from their names).
On the direct Chutes path, `ParseAttestationResponse`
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

Chutes sets `prov.SkipSigningKeyCache = true` in `internal/provider/registry/registry.go`
because each E2EE request requires a fresh single-use `E2ENonce` and
`InstanceID`, not only a cached public key. Chutes shares the proxy's unified
[`authorizationStore`](../../../internal/proxy/authorization.go), which stores
the `REPORTDATA`-verified ML-KEM-768 `signingKey` alongside the report and a
one-shot `singleUseMaterial` handle for the leader verification's instance and
nonce.

In [`inferMaterialPool`](../../../internal/proxy/authorized_inference.go), each
attempt binds the nonce pool to the verified authorization:

1. Acquires a verified generation from `loadAuthorization`. On attempt 0 of a
   cold verification, the leader's `singleUseMaterial` (`claimed atomic.Bool`)
   hands its `InstanceID`, `E2ENonce`, and `ChuteID` to at most one caller
   after verifying matching generation and constant-time `signingKey` equality.
2. Subsequent callers and retries fetch fresh material from
   `NoncePool.FetchE2EEMaterial`, verify that `mat.ChuteID` matches the
   generation's bound `chuteID`, and compare `mat.E2EPubKey` against the
   generation's `signingKey` in constant time (`subtle.ConstantTimeCompare`).
3. **Key- or chute-mismatch failover:** If `mat.ChuteID` differs from the
   generation's `chuteID` or `mat.E2EPubKey` differs from the generation's
   `signingKey` (for example after `MarkFailed` shifts selection to a different
   instance, an instance restarts, or the model resolves to another chute), teep
   invalidates `NoncePool` for both the authorized and returned chute IDs,
   deletes only the matching authorization generation, and runs a fresh
   verification to attest the new mapping and key.
4. **Peer-claimed leader material:** If a concurrent caller sees that a peer
   claimed the leader's single-use material, `acquireMaterialPoolEntry` returns
   `errMaterialClaimedByPeer` so the next attempt in `inferMaterialPool` draws
   fresh single-use material from the nonce pool.

### Request-time failover, retries, and cache invalidation

Chutes E2EE runs the single `inferMaterialPool` loop (`chutesMaxAttempts = 3`
total attempts, defined in [`internal/proxy/proxy.go`](../../../internal/proxy/proxy.go)
and run in [`internal/proxy/authorized_inference.go`](../../../internal/proxy/authorized_inference.go))
on top of the shared `authorizationStore` and `provider.PrepareInference`
pipeline. Retry bounds, error classification, unchecked 2xx refusal, and
invalidation rules are maintained in
[inference retry contracts](../../transport/retries.md#chutes-e2ee-instance-failover).

Chutes-specific details in that path:

- **Activation:** `inferMaterialPool` runs when `e2ee = true` and
  `prov.E2EEMaterialFetcher != nil`. With `e2ee = false`, or in standalone
  `teep verify`, teep makes a single attempt with no retry.
- **Provider HTTP 429 behavior:** Chutes' `api/e2e/router.py`
  (`chutesai/chutes-api@3b5609f4`, lines 266–269 and 323–328) returns HTTP 429
  (`"Instance is at maximum capacity, try again later"`) for a saturated
  instance; under the shared retry contract, teep forwards 4xx responses to the
  client without failover.

Instance deprioritization (`MarkFailed`), pre-header rollback in
`downstreamWriter`, HTTP 4xx handling, and terminal `Invalidate` follow
[inference retry contracts](../../transport/retries.md#chutes-e2ee-instance-failover).

## Attestation evidence and cryptographic binding

- **Endpoints (`internal/provider/chutes/chutes.go`):**
  - `GET /e2e/instances/{chute}` returns `instances[]` (`instance_id`,
    `e2e_pubkey`, `nonces[]`), `nonce_expires_in`, and `nonce_expires_at`.
  - `GET /chutes/{chute}/evidence?nonce=<64-hex>` returns `evidence[]`
    (`quote` as base64 TDX quote, `gpu_evidence`, `instance_id`, `certificate`,
    and optional `tee_type`, `attested_body`, `signature`,
    `gpu_evidence_raw`, `workload`, `nvswitch_evidence_raw`),
    `failed_instance_ids`, and optional `excluded_instance_ids`. teep
    does not use `gpu_evidence_raw` (`gpu_evidence` as a JSON string),
    `workload` or `nvswitch_evidence_raw` (`instanceEvidence`).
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
  refuses an empty `e2ePubKey`. The shared verification pipeline in
  [`internal/attestpipeline/pipeline.go`](../../../internal/attestpipeline/pipeline.go)
  passes this requester nonce to `attestation.VerifyNVIDIAGPUDirect` (local
  SPDM verification) and `attestation.GPUEvidenceToEAT` for online NRAS
  verification.
- **No echoed nonce:** Chutes' evidence response echoes no top-level nonce
  (`raw.NonceSource = attestation.NonceSourceNotEchoed`). In
  `internal/attestation/report.go`, `evalNonceMatch` reports `nonce_match` as
  `Fail` with detail `"no echoed nonce; freshness rests on tee_reportdata_binding"`.
  Freshness is enforced by `tee_reportdata_binding` and
  `nvidia_nonce_client_bound`.
- **`attested_body` and `signature` across paths:**
  - In [`chutesai/chutes-api`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/schemas.py#L68-L75)
    (`TeeInstanceEvidence` in `api/server/schemas.py`), `signature` is an
    RSA-PKCS1v15-SHA256 signature of `attested_body`, signed with the host TLS
    private key and verifiable against the entry's quote-bound `certificate`
    public key (`REPORTDATA[32:64]` binds `SHA-256(cert SPKI)` per
    [`api/instance/util.py:1120`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/instance/util.py#L1120)
    and
    [`api/server/util.py:666-670`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/util.py#L666-L670)).
    teep does not check `REPORTDATA[32:64]` (`ReportDataVerifier.VerifyReportData`
    checks only `reportData[:32]`) and does not yet verify `signature` on any path.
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
    Because teep does not yet verify `signature` against the quote-bound
    certificate key, `attested_body` does not currently establish freshness in
    teep. On NanoGPT, `e2e_pubkey` is absent, so `ParseEvidence` sets
    `NonceSourceAttestedBody` (which `evalNonceMatch` in
    `internal/attestation/report.go` reports as
    `"nonce stated in an unverified body; no quote binds it"`), and
    `signing_key_present`, `e2ee_capable`, `tee_reportdata_binding`, and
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
    JSON events containing `e2e_init`, `e2e`, `usage`, or `e2e_error`. `e2e_init` carries a base64 1088-byte ML-KEM-768
    ciphertext encapsulated to `e2e_response_pk`; teep decapsulates and derives
    the 32-byte `streamKey` with HKDF-SHA256 (`salt = ct[:16]`,
    `info = "e2e-stream-v1"`). Each `e2e` event carries base64
    `nonce(12) || ciphertext || tag(16)` decrypted with ChaCha20-Poly1305
    (stream chunks are not gzipped) and written as plaintext SSE to the client.
    The relay and probe require exactly one recognized member per data
    object. They reject duplicate, case-variant, null or mixed event
    members before processing the event. A usage event cannot hide an
    outer `e2e_error` member. Additional metadata may accompany a valid member.
    The relay and probe read decrypted SSE lines across chunk boundaries.
    They accept clean EOF without a marker. Either stream can carry
    `data: [DONE]`. After each marker, only bounded blank lines and
    comments may follow in that stream. The relay records an observed
    marker even if a later check or write fails. It forwards one marker
    only after it decrypts at least one chunk and both streams finish
    successfully with a marker in at least one stream. Generated markers and errors start separate events.
    Each decrypted SSE data line must contain a JSON object or the
    end marker; a bare decrypted JSON object is normalized to SSE `data:`
    framing, and any other non-SSE line is rejected. A top-level `error` member
    in a decrypted object (including null), an explicit
    `event: error`, invalid trailing data or a read failure prevents
    confirmation. These framing failures alone
    do not trigger a retry or invalidate the cached report or nonce pool.
    An `e2e` event before `e2e_init`, an unparseable or ambiguous event, or an
    `e2e_error` event fails with `e2ee.ErrDecryptionFailed`; teep logs the
    length of the raw JSON `e2e_error` value, not its text. Plaintext `usage`
    events are parsed only for `completion_tokens` throughput stats, and pure
    `usage` schema failures fail with `e2ee.ErrRelayFailed` rather than
    `e2ee.ErrDecryptionFailed`.
  - **Non-streaming response decryption (`RelayNonStreamChutes` /
    `DecryptResponseBlobChutes`):** Reads up to 10 MiB of
    `kemCiphertext(1088) || nonce(12) || ciphertext || tag(16)`, decapsulates
    with the client's ephemeral key, derives `responseKey` with HKDF-SHA256
    (`salt = ct[:16]`, `info = "e2e-resp-v1"`), decrypts ChaCha20-Poly1305, and
    gunzips (bounded to 10 MiB decompressed).
  - **Key cleanup (`ChutesSession.Zero`):** Clears `RequestCiphertext` and nils
    all key references; Go's `crypto/mlkem` does not expose in-place zeroing of
    decapsulation key bytes.
  - **Standalone probe (`verifyChutesProbe` in
    [`internal/verify/e2ee.go`](../../../internal/verify/e2ee.go), dispatched by
    `testStandaloneInference` in
    [`internal/verify/tls_inference.go`](../../../internal/verify/tls_inference.go)):** Sends a
    single streaming chat request to `{base_url}/e2e/invoke` after teep
    evaluates the report policy, verifies the key binding to the client
    nonce and checks GPU admission. An enforced failure prevents this
    request even when the proxy has encryption disabled. The probe
    retires its [private connection pool](../../transport/README.md#request-and-response-ownership)
    after response cleanup or a send failure. It requires `e2e_init`
    and at least one decrypted `e2e` chunk. The probe validates JSON
    on complete lines across chunks and accepts empty separators and
    `[DONE]`. The factor detail counts decrypted chunks, any
    cleartext `usage` events, and bounded non-standard response header
    names (never values).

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
  trustworthy as the live deployment at capture time. In the committed
  `chutes_chutes` capture
  ([`internal/integration/testdata/current/chutes_chutes`](../../../internal/integration/testdata/current/chutes_chutes),
  `Qwen/Qwen3.6-27B-TEE`, captured `2026-11-13`), `MRTD` (`261ce538b435e2d0…`)
  and `RTMR0` match the pinned allowlists while `tee_boot_config` fails on
  unpinned `RTMR2` `e1de99043052f3e1…` (allowed to fail by default, so teep
  reports the mismatch without blocking the host).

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
- **Unverified `attested_body` signature:** `signature` is verifiable against
  the entry's quote-bound TLS certificate public key (`REPORTDATA[32:64]`,
  defined in `TeeInstanceEvidence` in
  [`chutesai/chutes-api/api/server/schemas.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/schemas.py#L68-L75)),
  but teep does not yet verify it.
- **Unattested relay TLS:** `api.chutes.ai` and `llm.chutes.ai` use WebPKI + CT
  TLS without attestation binding. Disabling E2EE (`e2ee = false`) sends
  plaintext prompts to `llm.chutes.ai`.

## Test coverage

- **Provider parsing, attester, preparer, and resolution:**
  [`internal/provider/chutes/chutes_test.go`](../../../internal/provider/chutes/chutes_test.go),
  [`internal/provider/chutes/evidence_test.go`](../../../internal/provider/chutes/evidence_test.go),
  [`internal/provider/chutes/alias_test.go`](../../../internal/provider/chutes/alias_test.go),
  [`internal/provider/chutes/fuzz_test.go`](../../../internal/provider/chutes/fuzz_test.go),
  [`internal/provider/chutes/models_test.go`](../../../internal/provider/chutes/models_test.go),
  and [`internal/provider/chutes/resolve_test.go`](../../../internal/provider/chutes/resolve_test.go).
- **Nonce pool, binding, and policy:**
  [`internal/provider/chutes/noncepool_test.go`](../../../internal/provider/chutes/noncepool_test.go),
  [`internal/provider/chutes/reportdata_test.go`](../../../internal/provider/chutes/reportdata_test.go),
  [`internal/provider/chutes/gpu_nonce_test.go`](../../../internal/provider/chutes/gpu_nonce_test.go),
  and [`internal/provider/chutes/policy_test.go`](../../../internal/provider/chutes/policy_test.go).
- **E2EE encryption and relay:**
  [`internal/provider/chutes/e2ee_test.go`](../../../internal/provider/chutes/e2ee_test.go),
  [`internal/e2ee/chutes_test.go`](../../../internal/e2ee/chutes_test.go), and
  [`internal/e2ee/relay_chutes_test.go`](../../../internal/e2ee/relay_chutes_test.go).
- **Proxy failover, cold start, and shared pipeline:**
  [`internal/proxy/chutes_cold_start_test.go`](../../../internal/proxy/chutes_cold_start_test.go),
  [`internal/proxy/proxy_test.go`](../../../internal/proxy/proxy_test.go),
  [`internal/attestpipeline/pipeline_test.go`](../../../internal/attestpipeline/pipeline_test.go),
  [`internal/provider/registry/registry_test.go`](../../../internal/provider/registry/registry_test.go),
  and [`internal/verify/chutes_capture_test.go`](../../../internal/verify/chutes_capture_test.go).
- **Offline integration replay:**
  [`internal/integration/chutes_test.go`](../../../internal/integration/chutes_test.go)
  replays the captured `chutes_chutes` fixture under production
  `ChutesDefaultAllowFail` and `InapplicableFactors`.
