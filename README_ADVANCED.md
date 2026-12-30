# TEE Proof — Technical Reference

Detailed cryptographic and attestation documentation for security engineers. For an overview, see [README.md](README.md).

For provider implementation and transport changes, see
[provider architecture and documentation](docs/providers/README.md) and the
[HTTP and TLS transport reference](docs/transport/README.md), including
[retry contracts](docs/transport/retries.md),
[redirect policy](docs/transport/redirects.md), and
[required transport tests](docs/transport/testing.md).

## Attestation Architecture

Most providers use Intel TDX for CPU attestation and NVIDIA confidential computing for GPU attestation. Tinfoil uses AMD SEV-SNP. Providers differ in how the secure channel between client and TEE is established.

### Venice AI (E2EE)

By default, teep uses [Venice near-v4](docs/providers/venice/venice_support.md#sealed-chat-through-near)
for Venice's five NEAR-backed models and [Venice v1](docs/providers/venice/venice_support.md)
for its five ACI/1 compatibility models.

A Venice `near-v4` route encrypts the normalized chat body, including
tools, to an Ed25519 model key and authenticates the response. The relay
TLS certificate has no quote binding.

On Venice `v1`, the TDX quote binds the client nonce and the address of
the secp256k1 key. The quote covers the model VM on dstack routes and the
[gateway](docs/attestation_gaps/aci_gateway.md) on ACI/1 compatibility
routes. The binding does not prove where the private key was generated
or who else holds a copy.

On Venice v1, teep uses a fresh ECDH key pair for each message and AES-256-GCM to
encrypt `messages[].content` (a string or serialized array). **Keep
confidential data out of tool arguments, reasoning fields and other
unprotected fields.** The relay can read those fields after TLS termination.

Venice v1 uses a separate session public key for response content.
The relay can substitute that key. Successful decryption does not
authenticate the sender. See [field coverage](docs/api_support.md#venice).

### NEAR AI Direct (TLS Pinning)

NEAR AI Direct establishes one indexed route per model and binds its TLS certificate to attestation. See the [routing and capture contract](docs/providers/near/near_attestation.md#neardirect-backend-selection) for configured origins, lifetime selection, and fresh attestation connections. The proxy:

1. Resolves the model's subdomain via `completions.near.ai/endpoints`.
2. Connects to the model-specific subdomain.
3. Fetches attestation on the same TLS connection.
4. Extracts `tls_cert_fingerprint` from the attestation response.
5. Verifies the server's TLS certificate SPKI matches the attested fingerprint.
6. Confirms the fingerprint is bound to the TDX REPORTDATA via `sha256(signing_address ‖ tls_cert_fingerprint)` in the first 32 bytes, with the nonce in bytes 32–64.
7. Sends the request through a pool scoped to the provider, authority, and attested SPKI. Every new connection authenticates that SPKI before request bytes are sent.

The report, transport identity, and required authenticated E2EE key form one cached authorization. Evidence expiration alone does not trigger renewal. HTTP/2 streams and reconnects reuse authorization within its attested scope. See the [transport contract](docs/transport/README.md#routes-and-authorizations) for admission checks, key failure classification, and approval withdrawal.

Both NEAR providers require `signing_algo=ed25519` for model REPORTDATA binding.
The signing address must contain the same 32 bytes as the validated Ed25519
public key; it is not a hash of that key. Teep compares the decoded values in
constant time before checking the address, TLS fingerprint, and nonce against
REPORTDATA. A substituted public key fails binding even when repeated response
fields agree. E2EE admission requires successful binding even if `allow_fail`
permits this factor to fail. The gateway's separate signing-address scheme is
unchanged.

NEAR responses use provider-specific typed envelopes with strict nested
decoding. Direct responses must repeat one complete model report consistently;
cloud responses must contain distinct gateway evidence and an unambiguous
model array. See the [NEAR parser contract](docs/providers/near/near_attestation.md) for field
validation, representation comparison, and schema-policy boundaries.

### NEAR AI Cloud (Gateway TLS Pinning)

NEAR AI Cloud routes all traffic through a single TEE-attested API gateway (`cloud-api.near.ai`) that itself runs in an Intel TDX enclave. The proxy:

1. Connects to `cloud-api.near.ai`.
2. Fetches attestation with `provider=near` on the same TLS connection. The response includes model and gateway attestation.
3. Verifies that the gateway TLS peer SPKI matches the reported fingerprint. Attestation authentication also requires successful gateway REPORTDATA binding, which is separately allowed to fail by default.
4. Verifies the gateway's own TDX quote, event log, and compose binding (Tier 4 factors). A gateway MRTD that is not in the allowlist fails `gateway_tee_measurement`; teep reports this failure and does not block the request by default.
5. Sends the request through the gateway SPKI pool with `X-Model-Pub-Key` from its cached authorization. TLS-only requests also require successful model-key binding. E2EE uses the same key for a fresh encryption session. New model backend scopes require full verification.

To use [sealed v4 chat](docs/api_support.md#nearcloud-sealed-chat) for
specific models, set `TEEP_CONFIG` to a TOML file with this section.

```toml
[providers.nearcloud]
api_key_env = "NEARAI_API_KEY"
e2ee = true
near_v4_models = ["Qwen/Qwen3-VL-30B-A3B-Instruct"]
```

Use exact upstream IDs without the `nearcloud:` prefix. The list applies
to both `serve` and `verify`. Omit it to keep v3 for all encrypted requests.
Teep rejects an empty list, duplicates, known non-chat models, disabled
E2EE or use on another provider. Teep checks model availability at request
time. A selected model can use only chat completions.

The gateway hint does not independently prove backend selection. See [NEAR routing and recovery limits](docs/providers/near/near_attestation.md#nearcloud-model-routing).

Tier 4 defines 15 gateway verification factors covering gateway nonce, quote, cert chain, debug mode, measurement allowlists, REPORTDATA binding, compose binding, CPU registry, event log integrity, and TCB checks.

### NanoGPT (TLS, dStack or ACI/1 Format)

NanoGPT runs inference nodes using the dStack TEE framework, and forwards other models to the private-ai-gateway. The proxy:

1. Fetches attestation and inspects the JSON keys to determine the format. In dStack format, NanoGPT uses `signing_public_key` (not `signing_key`) and allows the event log to be either a JSON array or a JSON-encoded string (`eventLogFlexible`). An ACI/1 response (`api_version`) attests the private-ai-gateway and is parsed with the shared `internal/provider/aci` package.
2. Verifies the TDX quote and event log against the dStack measurement policy, or, for ACI/1, the gateway quote against the gateway policy shared with Venice and Phala Cloud.
3. Forwards the request over a standard TLS connection to `nano-gpt.com`.

E2EE is off by default for NanoGPT, so the request goes in plaintext over TLS to `nano-gpt.com`. With `e2ee = true`, for ACI/1 models, teep encrypts the message content with E2EE v2 of the private-ai-gateway (secp256k1 ECDH + AES-256-GCM, with field-bound associated data) to the gateway key that the gateway quote binds; dStack models fail closed while E2EE is enabled, and NanoGPT did not forward E2EE v2 on 2026-10-30. `nano-gpt.com` is not in the attested keyset: NanoGPT is an unattested hop in front of the gateway, which relays the encrypted content. See [NanoGPT provider support](docs/providers/nanogpt/nanogpt_support.md).

### Chutes (E2EE, Multi-Instance, ML-KEM-768)

Chutes runs multiple confidential compute instances per model. The proxy uses a two-step protocol:

1. **Discovery**: `GET /e2e/instances/{chute}` returns a list of available instances, each with an ML-KEM-768 public key and a one-time nonce.
2. **Evidence**: `GET /chutes/{chute}/evidence?nonce={hex}` returns the TDX quote and optional GPU evidence for the selected instance. The GPU evidence answers the SPDM requester nonce `sha256(nonce_hex + e2e_pubkey_base64)` over the client nonce, the value that REPORTDATA binds.
3. Verifies the TDX quote and REPORTDATA binding: `sha256(nonce_hex + e2e_pubkey_base64)` is placed in REPORTDATA.
4. Performs ML-KEM-768 key encapsulation to derive a shared secret.
5. Encrypts the request body with ChaCha20-Poly1305.
6. Derives a separate stream key from the ML-KEM ciphertext in `e2e_init` and decrypts each response chunk.

Nonces are managed by a pool per instance to avoid repeated evidence fetches on every request. Failed instances are tracked for failover across the multi-instance deployment.

### Phala Cloud (ACI/1 Gateway)

Phala Cloud serves its TEE models through the dstack private-ai-gateway. The proxy:

1. Sends requests to `tee.redpill.ai`, a TEE-only domain of the gateway, which routes only to verified TEE upstreams.
2. Fetches the gateway's ACI/1 report from `/v1/aci/attestation` with the client nonce and parses it strictly; any other format fails. The certificate key of the connection must equal the keyset TLS key for the host, and inference connections are pinned to that key.
3. Verifies the gateway TDX quote, event log and compose binding, and the ACI/1 §3.2 REPORTDATA: sha256 of a statement over the workload keyset digest and the client nonce. The quote therefore binds every keyset field.
4. Lists the attested sessions of the model's upstreams (ACI/1 §8), audits a bounded set of them (TDX quote, MRTD/MRSEAM, REPORTDATA, channel binding, GPU evidence, and for the Phala model CVM the compose binding and event log), and pins the sessions that pass on every request (`provider.aci_session_ids`, §5.3); the gateway serves the request only through one of them.
5. Requires each successful inference response to carry the verified `X-ACI-Keyset-Digest`; a response of another digest fails, and the next request verifies again (ACI/1 §5.2, §3.1).
6. Fetches the signed ACI receipt of each successful response over the pinned connection and verifies its signature, keyset, request and response hashes, and the pinned session it cites (ACI/1 §7, §9.3). A non-stream response reaches the client only after the receipt verifies.

Teep selects the E2EE suite from the authenticated keyset. A v2.1 entry requires X25519, a sealed request key and a MAC on each response object. A keyset with only known v2 suites uses secp256k1. The report carries no GPU evidence; the GPU factors are allowed to fail. See [Phala Cloud provider support](docs/providers/phalacloud/phalacloud_support.md).

### Tinfoil Cloud (EHBP via Router)

Tinfoil Cloud routes traffic through a model router at `inference.tinfoil.sh` that runs in an AMD SEV-SNP enclave. The proxy:

1. Fetches attestation from the router's `/.well-known/tinfoil-attestation` endpoint with the client nonce.
2. Verifies the SEV-SNP attestation report: checks the AMD certificate chain, debug policy, REPORTDATA binding, and TCB version.
3. Extracts the HPKE X25519 public key from the attestation's `report_data.hpke_key`.
4. Optionally verifies Sigstore code measurements: fetches the DSSE bundle from the model's GitHub repo and compares the signed code measurement against the live enclave's SEV-SNP MEASUREMENT register.
5. Creates an EHBP session: generates an ephemeral X25519 keypair, encapsulates against the router's public key.
6. Encrypts the entire request body using AES-256-GCM with the derived shared secret, framed as chunked EHBP frames (`[4-byte length][AEAD ciphertext]`).
7. Sends the request with `Ehbp-Encapsulated-Key` header carrying the encapsulated key.
8. Decrypts the response using `Ehbp-Response-Nonce` header for key derivation.

The router decrypts, forwards to the per-model inference enclave internally, and re-encrypts the response. The EHBP key belongs to the router, not the per-model enclave.

### Tinfoil Direct (EHBP to Enclave)

Tinfoil Direct connects to per-model inference enclaves at `{model-slug}.inference.tinfoil.sh`. The proxy:

1. Resolves the model's enclave domain via the `/.well-known/tinfoil-proxy` discovery endpoint.
2. Fetches attestation directly from the enclave.
3. Verifies the SEV-SNP report and Sigstore code measurements (same as Cloud).
4. The EHBP key belongs to the inference enclave itself — no router intermediary.
5. Encrypts and decrypts using the same EHBP protocol as Cloud.

This provides true end-to-end encryption: the shared secret is derived between the client and the inference enclave, with no intermediary capable of decryption.

## Provider Comparison

| Provider | Attestation | Channel Security | REPORTDATA Binding |
|----------|-------------|------------------|--------------------|
| Venice AI | [Sealed routes](docs/providers/venice/venice_support.md#sealed-chat-through-near) use NEAR gateway and model quotes. For v1, dstack: TDX + NVIDIA; ACI/1: gateway TDX, plus relayed upstream GPU evidence (absent from some responses) | Sealed chat or v1 message content only (secp256k1 ECDH + AES-256-GCM): dstack to the model enclave; ACI/1 to the gateway | Sealed chat binds Ed25519 addresses and the client nonce. For v1, dstack: the enclave key address and the client nonce; ACI/1: the gateway signing key address and the client nonce in the gateway quote |
| NEAR AI Direct | TDX + NVIDIA | TLS pinning (model subdomain) | `sha256(signing_address ‖ tls_fingerprint)` + nonce |
| NEAR AI Cloud | TDX + NVIDIA | TLS pinning (gateway) | `sha256(signing_address ‖ tls_fingerprint)` + nonce |
| NanoGPT | Chutes evidence relayed by NanoGPT: TDX + GPU evidence; dstack: TDX + NVIDIA; ACI/1: gateway TDX, plus relayed upstream GPU evidence | None (plaintext over TLS to NanoGPT). With `e2ee = true`, ACI/1 requires E2EE v2 (secp256k1) to the gateway; NanoGPT does not forward it, so no model is served | Chutes evidence: not verifiable (the relayed response carries no `e2e_pubkey`); dstack: the signing key address and the client nonce; ACI/1: the gateway signing key address and the client nonce in the gateway quote |
| Chutes | TDX + GPU evidence | E2EE (ML-KEM-768 + ChaCha20-Poly1305) | `sha256(nonce_hex + e2e_pubkey_base64)` |
| Phala Cloud | ACI/1 gateway TDX | E2EE v2.1 (X25519) or v2 (secp256k1) to the gateway | `sha256` of the ACI/1 statement over the keyset digest and the nonce, in the gateway quote |
| Tinfoil Cloud | SEV-SNP | E2EE (HPKE X25519 + AES-256-GCM) | `sha256(algorithm URI ‖ nonce ‖ sha256(crypto_material) ‖ sha256(device_evidence))` in REPORTDATA[0:32], zeros in [32:64]; `crypto_material` holds the HPKE key and the TLS key fingerprint |
| Tinfoil Direct (disabled since 2026-11-12) | SEV-SNP | E2EE (HPKE X25519 + AES-256-GCM) | `sha256(algorithm URI ‖ nonce ‖ sha256(crypto_material) ‖ sha256(device_evidence))` in REPORTDATA[0:32], zeros in [32:64]; `crypto_material` holds the HPKE key and the TLS key fingerprint |

For Venice v1 and NanoGPT dstack and gateway quotes, teep checks the
last 20 bytes of Keccak-256 of the uncompressed secp256k1 public key
without its `04` prefix at REPORTDATA offsets 0–19. It checks the client
nonce at offsets 32–63.

## Verification Factor Reference

Each factor produces `PASS`, `FAIL`, or `SKIP`. Factors marked `[ENFORCED]` block requests when they fail. The CLI is the canonical per-factor reference: run `teep help factors` for the complete 62-factor specification, `teep help tiers` for one-line summaries, or `teep help <factor>` for any individual factor (implemented in [cmd/teep/help.go](cmd/teep/help.go)).

| Tier | Range | Scope |
|------|-------|-------|
| **Tier 1: Core Attestation** | 1–11 | Client nonce echo, hardware quote presence, parsing, certificate chain, signature, and debug state (Intel TDX QuoteV4 or QuoteV5, AMD SEV-SNP), enclave encryption key presence, response schema, and measurement, hardware, and boot allowlists. On AMD SEV-SNP, a failed certificate retrieval and a rejected certificate or report fail the same factors with different details (see [AMD certificate retrieval](docs/providers/tinfoil/tinfoil_support.md#amd-certificate-retrieval)). |
| **Tier 2: Binding & Crypto** | 12–30 | Hardware `REPORTDATA` key binding, Intel PCS and SEV-SNP TCB currency and revocation, NVIDIA GPU SPDM, EAT, and NRAS verification, E2EE capability and live usability, and ACI/1 workload keyset custody, keyset binding, X25519 derivation, attested sessions, session host coverage, signed receipts, and request transformation checks (see [ACI/1 gateway gaps](docs/attestation_gaps/aci_gateway.md), [Phala Cloud receipts](docs/providers/phalacloud/phalacloud_support.md#receipts), and [dstack KMS key custody](docs/attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody)). |
| **Tier 3: Supply Chain & Channel Integrity** | 31–46 | Attested TLS key binding, [CPU and GPU binding](docs/attestation_gaps/gpu_cpu_binding.md), NVSwitch binding, model weight hashes, build transparency and component and signer recognition, Proof of Cloud CPU registry, dstack compose binding, Sigstore and Rekor verification, TDX event-log replay, and [NEAR compose-manager](docs/attestation_gaps/near_compose_manager.md) quote, TCB, and action-log checks. |
| **Tier 4: Gateway Attestation** | 47–61 | Independent verification of gateway enclaves (`nearcloud`, [Venice sealed chat](docs/providers/venice/venice_support.md#sealed-chat-through-near), `tinfoil_v3_cloud`, and the shared `private-ai-gateway` for Venice, Phala Cloud, and NanoGPT ACI/1): gateway nonce, quote, cert chain, signature, debug bit, measurement, hardware, and boot allowlists, `REPORTDATA` binding, [gateway compose binding](docs/measurement_allowlists.md#gateway-policy), Proof of Cloud registry, event-log replay, and Intel PCS and SEV-SNP TCB currency and revocation. For `tinfoil_v3_cloud`, Venice ACI/1, and NanoGPT ACI/1, Tier 4 is the only CPU attestation exposed; Phala Cloud additionally audits upstream sessions under Tier 2. |

### Unverified evidence

In addition to the 61 configurable factors, `teep help factors` lists
`evidence_verified` as entry 62. [Report construction](internal/attestation/report.go)
adds this failure when required evidence lacks a verification result.
For example, an encrypted canonical ACI route that requires v2.1 must
have an authenticated v2.1 key. Allowing `aci_keyset_binding` to fail
cannot supply that key or waive `evidence_verified`.

## Published Results: "Not yet handled by TEE Proof"

"Not yet handled by TEE Proof" is the state of a published result that teep
could not verify, in one of these cases:

- The reason is in teep. For example, teep does not implement a check, a list
  in teep is not updated, or teep did not run the E2EE probe. The probe also
  does not run for some refused results: the result stays refused, and the
  label is the cause of the missing E2EE result.
- The cause is not decided: it can be in teep or at the provider.

The label does not say that the provider passed or failed, and it is not a
refusal of the provider. It is also not a factor result: each factor stays
PASS, FAIL or SKIP, and teep still blocks requests when an enforced factor
fails. The label is applied to a result when it is published from captures;
teep prints factor results only.

## Supply-chain evidence and policy

Each image policy needs a unique, nonempty repository name. Startup
validation and lookup trim surrounding whitespace and ignore case.
Use one entry with both tier flags if the same policy applies to the
model and gateway. A provider with no supply chain surface must omit
image and organization signer rules. Startup rejects unknown policy modes.

Supply-chain checks establish different properties. An allowed repository name
identifies a permitted component; it does not authenticate an image. For dstack compose evidence, [compose binding](internal/attestation/compose.go)
verifies `app_compose` against the quote's MRCONFIGID: `VerifyComposeBinding` (v1)
compares MRCONFIGID with `0x01 || sha256(app_compose)`.
`VerifyGatewayComposeBinding` (gateway CVM) and `VerifyModelCVMComposeBinding`
(attested sessions of Phala Cloud) accept v1 and v3. For v3 they compare MRCONFIGID with
`0x03 || sha256("dstack-mr-config-v3:\0" || document)` where the document is built
from `app_compose` and RTMR3 events. This binds the manifest to the attested
environment. A digest
in that manifest identifies image bytes; a mutable tag alone does not. Neither
form of compose binding establishes a publisher signature or a source audit.

The [component policy and evaluators](internal/attestation/report.go) distinguish:

- `ComposeBindingOnly`: no Sigstore provenance is required for that component.
  Digest-pinned compose evidence supplies the image reference; tag-only manifests
  provide a weaker configuration binding. Do not interpret this policy as image
  signature verification.
- `SigstorePresent`: evaluate transparency evidence, including Rekor signed-entry
  timestamps and inclusion proofs in the provenance path. A configured signing-key
  fingerprint adds an identity constraint; this category does not imply the same
  workflow/source identity checks as `FulcioSigned`.
- `FulcioSigned`: check Fulcio certificate presence, configured OIDC issuer and
  workflow identity, and allowed source repository, together with the
  transparency checks. Some policy entries explicitly set `NoDSSE`, which omits
  the DSSE signature-error check. Such entries must not be described as providing
  that additional signature guarantee.

For `sigstore_verification`, teep counts each repository and digest pair
once. A direct match means that Rekor returned entries for the digest in
the compose manifest. If that search returns no entries and the policy
names a signer, teep can check a [containing image index](docs/providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest).
An index match means the index lists the digest as its only Linux amd64
image and the index entry meets the repository policy. Teep reports
these matches separately and omits compose-only images from both counts.
Neither count establishes a publisher signature.

Teep requires a [Rekor search](internal/attestation/rekor.go) to return
an array of identifiers. Each must contain 64 or 80 hexadecimal digits,
as specified by [Rekor v1](https://github.com/sigstore/rekor/blob/v1.5.2/openapi.yaml#L49-L57).
Only an empty array counts as a search with no matches. A malformed
response fails the lookup before entry retrieval or image index discovery.

An empty Rekor search and an HTTP error have distinct diagnostics.
[Rekor](internal/attestation/rekor.go), [NRAS and JWKS](internal/attestation/nvidia.go)
and [Proof of Cloud](internal/attestation/poc.go) use the same
[response reader](internal/attestation/http_response.go). For a non-200
response it retains the status code and omits the body. Proof of Cloud
interprets HTTP 403 as an unregistered machine. Per-GPU NRAS error
diagnostics can include a numeric error code. Teep omits upstream error
messages and descriptions. The per-GPU claims are unverified diagnostics.
If teep cannot verify index coverage, the report includes the cause. A
failed lookup cannot establish that no matching index exists.

Repository recognition, signer recognition, transparency, and attested measurement
matching have separate outcomes. Read factor details and effective policy together:
a pass with compose-only exceptions is not a claim that every component is signed,
and an allowed failure remains a failure. Current factor defaults live in [the attestation implementation](internal/attestation/report.go)
and [config validation](internal/config/config.go), supply-chain policies live in
`internal/provider/*/policy.go`, and measurement allowlists live in
[provider defaults](internal/defaults/defaults.go); avoid treating a copied list
of factor names as the policy specification.

Provider evidence determines the scope of these checks:

| Provider | Supply-chain scope and implementation |
| --- | --- |
| NearDirect | Model-tier compose and component policy. See [policy](internal/provider/neardirect/policy.go) and [NEAR reference](docs/providers/near/near_attestation.md). |
| NearCloud | Extends the model policy with gateway components. Model and gateway compose bindings remain separate even when digest retrievals are shared. See [policy](internal/provider/nearcloud/policy.go) and [NEAR reference](docs/providers/near/near_attestation.md). |
| Venice | Sealed chat uses the NEAR Cloud supply chain policy. The v1 policy includes `neardirect.SupplyChainPolicy()` for dstack evidence and `aci.GatewayImages()` (`ComposeBindingOnly`) for ACI/1 in [policy](internal/provider/venice/policy.go); ACI/1 responses attest only the gateway, not model-host software (see [ACI/1 trust boundaries](docs/attestation_gaps/aci_gateway.md)). |
| Tinfoil | Signed release evidence and measurement matching use the Tinfoil pathway. Cloud authenticates the router (`tinfoil_v3_direct` is currently disabled). See [policy](internal/provider/tinfoil/policy.go) and [Tinfoil reference](docs/providers/tinfoil/tinfoil_support.md). |
| NanoGPT | Uses `ComposeBindingOnly` for dStack model-tier images (tag-based references do not establish immutable image identity) and ACI/1 `private-ai-gateway` images (`aci.GatewayImages()`). See [policy](internal/provider/nanogpt/policy.go) and [NanoGPT reference](docs/providers/nanogpt/nanogpt_support.md). |
| Chutes | Uses `NoSupplyChainPolicy()` in [registry construction](internal/provider/registry/registry.go), so teep performs no client-verified image provenance check for Chutes (see [sek8s evidence limitations](docs/attestation_gaps/sek8s_integrity.md)). |
| PhalaCloud | Uses `ComposeBindingOnly` for ACI/1 `private-ai-gateway` components (`aci.GatewayImages()`) with no model-tier images. See [policy](internal/provider/phalacloud/policy.go) and [Phala Cloud reference](docs/providers/phalacloud/phalacloud_support.md). |

Provider construction requires a real policy or the explicit
`NoSupplyChainPolicy()` sentinel. A missing policy is not interchangeable with that
sentinel. Supply-chain policies are defined in Go per provider with no TOML
configuration schema. Measurement allowlists are a separate trust input; see
[measurement policy and provenance](docs/measurement_allowlists.md).

These checks supply admission results. Their reuse follows the
[transport authorization contract](docs/transport/README.md), which separates
HTTP/2 connection reuse from authorization lifetime and publishes authenticated
identity, encryption key, and report together for every provider. Proposed
portable persistence and operator decisions are specified in the
[cache plan](docs/plans/supply_chain_caching.md), not assumed to be implemented here.

## TOML Configuration

Config file path is set via `TEEP_CONFIG`. File should have `0600` permissions — teep warns on startup if it is group- or world-readable.

### Local Access Controls

Teep listens for HTTP on loopback by default. For remote clients, use a
protected connection such as a TLS reverse proxy on the same host. Keep
the HTTP listener on loopback to protect the local API key and prompts
in transit between hosts.

Use lowercase ASCII field names in all TOML tables.
Teep rejects other spellings and empty access settings at startup.
Before updating an existing file, `--update-config` and `--config-out`
check its access settings. They preserve environment variable references
without resolving them in the output file. `--config-out` reads settings
from the destination. A new file inherits no settings from `$TEEP_CONFIG`.

```toml
# Optional local API key for inference endpoints (mutually exclusive with api_key).
# Overridden by TEEP_API_KEY. Clients send: Authorization: Bearer <key>
api_key_env = "TEEP_API_KEY"

# Optional Host header allowlist enforced on all routes (overridden by TEEP_ALLOWED_HOSTS).
# Matches host or host:port exactly (case-insensitive hostname, bracketed IPv6).
allowed_hosts = ["localhost:8337", "127.0.0.1:8337", "teep.example.com"]
```

- `api_key` / `api_key_env` / `TEEP_API_KEY`: protects all `/v1/*` inference `POST` endpoints and `POST /explore/infer` from any caller (browsers, DNS rebinding, other local processes, or network clients) that does not send a single valid `Authorization: Bearer <key>` header (the `Bearer` scheme name is matched case-insensitively per RFC 7235 §2.1). Unauthorized requests receive HTTP `401 Unauthorized` with `WWW-Authenticate: Bearer`. Monitoring and metadata routes (`/`, `/health`, `/events`, `/metrics`, `/v1/`, `/v1/models`, `/v1/tee/report`, `/explore`, `/explore/attest`) remain accessible without the key. When a local API key is configured, the `/explore` web page's inference button receives `401` because the page does not embed the key. Note that `teep verify` also loads `$TEEP_CONFIG`, so an `api_key_env` reference must be set in the environment (or overridden by `TEEP_API_KEY`) when sharing a config file.
- `allowed_hosts` / `TEEP_ALLOWED_HOSTS`: enforced on every route (including monitoring, metadata, and unmatched paths) to stop DNS rebinding attacks. Go's HTTP server can reject a missing or malformed `Host` header with HTTP `400 Bad Request` before teep handles the request. If the request reaches teep, a missing, malformed, or unlisted host results in HTTP `403 Forbidden`. Include `:port` when clients send a port (such as `localhost:8337`), or omit the port for default HTTP/HTTPS ports (`teep.example.com`).
- Built-in cross-origin protection (`http.CrossOriginProtection`): always enabled on the proxy server. It blocks cross-site browser state-changing requests (such as `POST` with `Sec-Fetch-Site: cross-site` or a foreign `Origin`) with HTTP `403 Forbidden` across all routes — stopping malicious web pages from triggering blind inference billing or `POST /explore/attest` fetches. Safe methods (`GET`, `HEAD`, `OPTIONS`), same-origin `/explore` requests, and non-browser clients (CLI tools, SDKs, reverse proxies) without browser headers are allowed.
- Why these three controls work together:
  - Built-in cross-origin protection stops direct cross-site browser `POST` requests, but cannot stop DNS rebinding (where a rebound domain appears `same-origin` to the browser).
  - `allowed_hosts` rejects requests to unlisted hosts on every route. For an allowed host, cross-site browser requests can still reach monitoring routes such as `GET /health`. The host check does not authenticate callers.
  - `api_key` restricts inference to callers holding the key (including local processes and network clients).
- Startup warnings (`teep serve`):
  - On loopback listen addresses (`127.0.0.1`, `[::1]`): `teep serve` logs a `WARN` if neither a local API key nor `allowed_hosts` is configured.
  - On non-loopback listen addresses (such as `0.0.0.0:8337` via `TEEP_LISTEN_ADDR`): `teep serve` logs a `WARN` unless **both** a local API key and `allowed_hosts` are configured.

```toml
[providers.venice]
base_url = "https://api.venice.ai"
api_key_env = "VENICE_API_KEY"
e2ee = true

[providers.neardirect]
base_url = "https://completions.near.ai"
api_key_env = "NEARAI_API_KEY"
e2ee = true

[providers.nearcloud]
base_url = "https://cloud-api.near.ai"
api_key_env = "NEARAI_API_KEY"
e2ee = true

[providers.nanogpt]
base_url = "https://nano-gpt.com/api"
api_key_env = "NANOGPT_API_KEY"
e2ee = false

[providers.tinfoil_v3_cloud]
base_url = "https://inference.tinfoil.sh"
api_key_env = "TINFOIL_API_KEY"
e2ee = true
```

`neardirect` and `nearcloud` enable `e2ee` and enforce `e2ee_usable` by default;
to opt into attested TLS-only mode instead, set `e2ee = false` and add
`e2ee_usable` to that provider's `allow_fail` list (see
[why teep refused my request](docs/api_support.md#why-teep-refused-my-request)).

Set global `allow_fail` either at the top level or in `[policy]`.
Teep rejects files that define it in both places, even if one list is empty.
To override it for one provider, put `allow_fail` in `[providers.NAME]`.
Teep rejects it in `[providers.NAME.policy]`. An explicit empty list
requires all factors to pass at that scope.

### Measurement Allowlists

Optional allowlists restrict which TDX measurements Teep accepts. Each
value has 96 hexadecimal digits (SHA-384). The `0x` prefix is optional.

```toml
[policy]
# VM image measurement — SHA-384 of initial TD image
mrtd_allow = [
  "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
]

# Intel SEAM module measurement
mrseam_allow = [
  "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
]

# Runtime measurement registers (replayed from event log)
rtmr0_allow = [
  "111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111",
]
```

Teep rejects empty measurement lists. Omit a field to inherit its global
value or, if absent, the built-in default. See
[measurement allowlists](docs/measurement_allowlists.md) for the checks
and how to update these values.

Standalone NEAR TLS-only chat probes add an operational `tls_inference` result.
An attempted failure blocks verification and cannot be listed in `allow_fail`.
This result is separate from the provider's E2EE factors and does not claim
E2EE success. See [standalone modes and captures](docs/providers/near/near_attestation.md#standalone-inference-and-captures).

## Re-verify a Capture

`teep verify PROVIDER --model MODEL --capture DIR` saves the requests and
responses of a verification. `teep verify --reverify DIR` verifies a saved
capture again with this teep:

1. Build teep with `make build`, so that the report names its version and
   commit.
2. Configure the provider of the capture. The API key can be a placeholder:
   a replay sends no request to the provider.
3. Run the command:

   ```sh
   NEARAI_API_KEY=placeholder ./teep verify --reverify DIR > reverified.txt
   ```

The output is a header and the new report. The header holds the version and
the commit of teep, the capture time and the verification time. A replay that
ends with an error prints the error text in place of the report. teep then
compares the report or the error text, without the header, with the
`report.txt` of the capture. It prints a difference to stderr and exits 1.

A new report has these limits:

- The allowlists, the policy and the TOML configuration are those of the
  teep that runs now, not of the capture.
- The verification time is the end of the capture. It applies to the Intel
  certificates, collateral and TCB status, to the NRAS and Proof of Cloud
  tokens, and to the ACI/1 keyset. A revocation after the capture is not
  seen. The AMD SEV-SNP and NVIDIA device certificates use the current time.
- The source of the Sigstore trusted root is in
  [Tinfoil provider support](docs/providers/tinfoil/tinfoil_support.md).
- The E2EE probe does not run. A capture of a blocked verification holds no
  probe result, so `e2ee_usable` stays skipped.
- Recording with `--capture` enforces a 10 MiB limit on each captured request
  and response body. If any recorded body exceeds 10 MiB, `--capture` fails
  closed instead of saving a truncated capture (so a run with `--capture` can
  fail where an uncaptured run succeeds).
