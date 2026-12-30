# ACI/1 Gateway: Attested Gateway, Unattested Inference Host

Venice, Phala Cloud, and NanoGPT route some TEE models through one shared, hardware-attested gateway that forwards prompts to separate inference hosts. Clients receive hardware proof of the gateway itself — not of the machine running the model — and each provider exposes a different relay and encryption boundary.

> For protocol-level limits that apply to every ACI/1 deployment, see [ACI/1 Specification: Assurance Limits and Deployment Requirements](aci_specification.md). This document assesses the live Phala Cloud, Venice, and NanoGPT deployments.

## The Problem

When a user sends a prompt to one of these models, hardware attestation covers the shared gateway, not the downstream inference host that processes the prompt. The shared gateway routes and fails over across multiple inference backends, and the provider relays consolidate user accounts, billing, and model catalogs, at the cost of terminating encryption at multi-tenant infrastructure, placing unattested provider relays in the plaintext or metadata path on Venice and NanoGPT, and hiding the inference host from the client. Relayed GPU evidence proves that genuine GPUs answered a challenge, but nothing in the gateway report proves which host holds those GPUs or what software runs on them — and two November 2026 Venice samples lacked GPU evidence. The remediations below preserve shared-gateway routing and consolidated billing while exposing upstream verification and keeping plaintext out of unattested relays.

The three providers also reach the shared gateway through different topologies. Phala Cloud clients connect directly to the gateway over pinned TLS with gateway-terminated E2EE v2.1 or v2, while Venice and NanoGPT clients connect to the provider's own servers, which then call the gateway.

| Provider | Client Path | E2EE to Gateway | Upstream Evidence | Main Remaining Risk |
| --- | --- | --- | --- | --- |
| Phala Cloud | Direct to `tee.redpill.ai` (SPKI-pinned TLS, TEE-only) | Yes (E2EE v2.1 or v2 and signed receipts) | Gateway-attested session snapshots (auditable and pinnable) | Upstream evidence is a snapshot, not client-challenged; stream content precedes its receipt; models routed to the NEAR AI gateway have no model host or GPU evidence |
| Venice | Via `api.venice.ai` (reported attestation hostname `api.redpill.ai`, forwarding policy unverified; inference host unobserved) | Venice E2EE (message content only; headers unauthenticated, no receipts) | None (relayed GPU evidence omitted in November 2026 samples) | Unattested inference host; Venice relays requests, sees non-content fields, and can substitute the client response key |
| NanoGPT | Via `nano-gpt.com` (reported attestation hostname `api.redpill.ai`, forwarding policy unverified; inference host unobserved) | Not forwarded by relay | None (relayed GPU evidence on working models) | NanoGPT reads plaintext requests and responses; unattested inference host; clients cannot fetch receipts |

When a client runs every check available today, it proves that the gateway is a genuine TDX CVM whose hardware quote binds its signing key and fresh client challenge, and whose secp256k1 custody chain identifies an approved key-release authority and gateway application. For Phala Cloud v2.1, the quote binds the advertised X25519 key but the custody chain does not prove its [KMS derivation](dstack_kms_key_custody.md#aci-x25519-custody). Phala Cloud allows the failed `aci_x25519_derivation` factor by default. An outside holder of the corresponding private key could decrypt captured requests. Clients cannot verify every gateway code image. Only Phala Cloud gives clients auditable upstream session records and signed receipts.

## Impact

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Security Impact

#### Unattested Inference Host and Missing GPU Evidence

- **Exposure:** Full plaintext prompts and responses on the inference host.
- **Attacker:** The operator of a downstream inference host, a relay that can omit GPU evidence when composing the attestation response, or whoever controls the gateway's routing configuration on Phala Cloud.
- **Attack:** Read prompts and responses in plaintext on the inference host, or serve prompts from a machine without verified confidential GPUs. On Phala Cloud, route a model only to the NEAR AI gateway, so that its session list holds only sessions of that gateway, whose evidence covers neither the model host nor its GPUs; a model that teep verified with a model host session before is then served through an unattested host.
- **Current controls:** On Phala Cloud (`tee.redpill.ai`), the attested gateway code verifies TEE upstreams and clients can audit and pin a bounded set of upstream session snapshots.
- **Control gap:** On Venice and NanoGPT, the client receives no upstream session evidence, and the November 2026 Venice fixtures omit GPU evidence; even on Phala Cloud, upstream evidence is a gateway-recorded snapshot rather than a response to the client's own challenge. On Phala Cloud, a model whose session list holds only NEAR AI gateway sessions passes every enforced factor: `aci_session_host_attested` fails for it and is allowed to fail by default, so the report states the gap but teep serves the request. The routing configuration that decides the session list is not measured (see [Inference Host and Upstream Gaps](#inference-host-and-upstream-gaps)).

#### Relay Exposure on Venice and NanoGPT

- **Exposure:** Full plaintext prompts and responses on NanoGPT; non-content request fields and forged or decrypted responses on Venice; inability for end users to fetch gateway receipts under the reseller's API key (see [ACI/1 Specification, Gap 2](aci_specification.md#gap-2-no-role-for-a-reseller-and-unquoted-capability-tampering)).
- **Attacker:** Venice or NanoGPT, operating the unattested intermediary servers between the client and the shared gateway.
- **Attack:** Read plaintext requests (NanoGPT, where E2EE is off by default) or non-content metadata (Venice), choose which gateway hostname handles inference, and — when E2EE is enabled — replace the client's response public key with its own to decrypt and forge responses.
- **Current controls:** Venice E2EE hides encrypted prompt message content from a passive relay, and Phala Cloud connects directly to the gateway's pinned TLS key with receipt verification.
- **Control gap:** Nothing prevents response-key substitution or metadata inspection on Venice, nothing prevents plaintext inspection on NanoGPT, and neither relay lets end users fetch gateway-signed receipts under their own identity.

#### Unverified Gateway Code and Static KMS Pins

- **Exposure:** Full decryption and response-signing capability inside the gateway while passing quote and key-custody checks.
- **Attacker:** The operator of the gateway application, or an attacker who compromises the key-release authority or authorization policy.
- **Attack:** Deploy modified gateway code under the same application identity so the KMS releases identical keys to the new code, or compromise an older accepted key pair.
- **Current controls:** Clients verify that the hardware quote measures the reported deployment manifest and matches static KMS root and application identity pins.
- **Control gap:**
  - The measured gateway deployment enables deterministic TLS keys and derives E2EE and signing keys for the whole application, so any release admitted by the KMS policy under the same application identity holds the pinned keys (ACI/1 allows a KMS that checks attestation to release keys to an "equivalent workload" without defining what makes two workloads equivalent, leaving that decision to the KMS policy).
  - Verifier policies do not yet check the manifest's container image digests or source provenance, and KMS root and application identity pins are checked statically rather than against live KMS attestation and on-chain policy (see [Dstack KMS Key Custody, Gap 2](dstack_kms_key_custody.md#gap-2-unverified-authorization-policy-and-unauthorized-container-releases)).

A gateway image that requires compose binding alone supplies no evidence
for the inference host. If the gateway has only these images, teep skips
optional lookups and reports the missing host digests as a failure of
`sigstore_verification`.

#### Format Downgrade from Host-Attested to Gateway-Only

- **Exposure:** Prompts routed through the shared gateway to an unattested inference host while passing the gateway verification policy (a third party cannot perform this downgrade because passing the gateway policy requires the real gateway's quote over the client nonce).
- **Attacker:** A provider (Venice or NanoGPT) that serves both direct host-attested dstack models and gateway-attested ACI/1 models.
- **Attack:** Answer an attestation request for a previously host-attested model with a genuine ACI/1 gateway report instead.
- **Current controls:** Teep checks the [configured Venice route](../providers/venice/venice_support.md#discovery-and-verification) before selecting a verifier. This local policy binds each model ID to one format and upstream name. It cannot authenticate the model weights.
- **Control gap:** Attestation responses do not bind a model to direct host attestation versus gateway-only attestation, so verifiers without per-model format pinning accept a silent downgrade.

#### Streamed Response Precedes Its Receipt

- **Exposure:** The user can receive streamed content before teep verifies the complete response (see [ACI/1 Specification, Gap 7](aci_specification.md#gap-7-stream-delivery-before-receipt-verification)).
- **Attacker:** An attacker on the path between the gateway and the client: a reseller, a relay, or a holder of the gateway's TLS key.
- **Attack:** Forge v2 response fields, reorder authenticated v2.1 objects or stall before stream completion.
- **Current controls:** On Phala Cloud with a direct, pinned connection, post-stream receipt checks detect path tampering reactively for completed streams.
- **Control gap:** V2.1 authenticates each event before delivery, but the final stream order is unknown until the receipt check. A disconnected client cannot confirm the final order. After it sends content, teep can still [drain the stream and check the receipt](../transport/retries.md) within limits. Venice does not serve receipts. NanoGPT ties them to the reseller's API key. A dishonest gateway can sign its own altered stream.

### Operational Impact

- Proof of Cloud outages and missing GPU evidence in November 2026 Venice samples force verifiers to waive those checks to avoid blocking models on the shared gateway. Enforced upstream session checks on Phala Cloud block a model when none of its sessions passes the audit (for example, every session uses an unsupported verifier type), and enforced GPU checks on NanoGPT block models when GPU evidence is empty.
- Gateway image updates change hardware boot and firmware measurements, blocking clients that pin compiled allowlists until the verifier updates its policy.

---

## Technical Background

### Shared Gateway Topology

```mermaid
flowchart LR
    PC["Phala Cloud Client"] -->|"Direct SPKI-pinned TLS + E2EE v2.1 or v2<br/>/v1/aci/attestation (TEE-only)"| TeeHost["tee.redpill.ai<br/>(private-ai-gateway CVM)"]
    VC["Venice Client"] -->|"TLS + Venice E2EE"| VRelay["api.venice.ai<br/>(unattested relay)"]
    NC["NanoGPT Client"] -->|"TLS (plaintext default)"| NRelay["nano-gpt.com<br/>(unattested relay)"]
    VRelay -->|"attestation via compatibility route<br/>/v1/attestation/report"| ApiHost["api.redpill.ai<br/>(reported hostname, inference host unobserved)"]
    NRelay -->|"attestation via compatibility route<br/>/v1/attestation/report"| ApiHost
    TeeHost --- GW["Shared TDX Gateway CVM<br/>(num_gpus: 0, serving: aggregator)"]
    ApiHost --- GW
    GW -->|"attested session (Phala)<br/>or unattested upstream"| Up["Upstream Inference Host<br/>(Phala CVM / Chutes / Other)"]
    KMS["dstack-kms"] -.->|"issues gateway keys"| GW
```

### Key Architectural Mechanics

- **ACI/1 response and three variants:** An ACI/1 report contains `attestation.evidence` (TDX quote, RTMR event log, `app_compose`, `key_custody` signatures, `downstream_tls_binding`), `workload_keyset` + `workload_keyset_digest`, `source_provenance`, and `service_capabilities` (`serving: "aggregator"`, plus optional `supported_multipart_constraint_endpoints` since [`673efd09`](https://github.com/Dstack-TEE/private-ai-gateway/commit/673efd09c2571f08049d180fa39f5e6b59462ba2), which is not hardware-bound).
  - **Phala Cloud** returns the canonical `/v1/aci/attestation` report (no echo fields, no GPU evidence).
  - **Venice** wraps the compatibility report with provider echo fields (`nonce`, `model`, `upstream_model`, `verified`).
  - **NanoGPT** returns the compatibility report with no echo fields and an `all_attestations` list containing one copy of the top-level report.
- **Two REPORTDATA schemes:** `/v1/aci/attestation` (Phala Cloud) binds `SHA-256` of the ACI/1 §3.2 statement over `workload_keyset_digest` and the client nonce, hardware-binding every keyset field. The compatibility route `/v1/attestation/report` (Venice, NanoGPT) uses dstack's layout binding only the `keccak256` signing-key address and client nonce (leaving `not_after`, `subject`, and `tls_public_keys` self-asserted) while relaying upstream GPU evidence.
- **Host-selected TLS binding, shared TLS keys, and TEE-only hostnames:** The gateway terminates TLS inside the CVM for `tee.redpill.ai`, `inference.phala.com`, and `api.redpill.ai` — unlike NEAR Cloud's model-terminated E2EE (see [NEAR Cloud Gateway Integrity](near_gateway_integrity.md#encryption-modes-on-near-cloud)), ACI/1 E2EE terminates at the gateway itself. In the November 2026 Venice fixtures, `dstack-ingress` sets `DETERMINISTIC_TLS_KEY: "true"`, deriving one shared TLS private key per domain from `dstack-kms` across all gateway replicas (see [Dstack KMS Key Custody, Gap 3](dstack_kms_key_custody.md#gap-3-shared-keys-across-replicas-and-models-hide-unlisted-key-holders)). The gateway sets `downstream_tls_binding` to the key for whichever hostname received the attestation request. The November 2026 fixtures (historical commit [`9200d3d8`](https://github.com/13rac1/teep/commit/9200d3d824c644c68822c4bef4f21f29b2679776)) list only `tee.redpill.ai` and `inference.phala.com` in `tee_only_domains` at revision `e9b6ae8a`, while the [current Venice ACI fixture](../../internal/integration/testdata/current/venice_aci/) names revision `6f5a0d93` and omits this setting. Neither observation establishes the current forwarding policy.
- **dstack identity and KMS key custody:** RTMR3 records the authenticated `"app-id"` runtime event, and `MRConfigID` binds `app_compose`: version 1 holds `sha256(app_compose)`, and version 3 (dstack 0.6) holds the hash of the dstack launch document that contains it (`attestation.VerifyGatewayComposeBinding`; see [Dstack Integrity Chain](dstack_integrity.md#rtmr3-replayable-from-event-log-already-verified)). Each workload key carries a two-signature secp256k1 chain over `keccak256`: the app key signs `{purpose}:{compressed kms_public_key}`, and the KMS root signs `dstack-kms-issued:` || `app_id` || compressed app key. In Phala's deployment, key release is governed by Phala's on-chain `KmsAuth` / `DstackKms` contract — though `dstack-kms` itself delegates authorization to a configurable `AuthApi::Webhook` or `AuthApi::Dev` rather than mandating an on-chain contract (see [Dstack KMS Key Custody](dstack_kms_key_custody.md#1-what-dstack-kms-enforces-locally-vs-what-it-delegates)).

---

## Verification Surface

This section summarizes what any remote verifier can independently verify today across the three providers.

| Property | Phala Cloud | Venice | NanoGPT |
| --- | --- | --- | --- |
| Gateway TDX quote, Intel cert chain, debug bit, RTMR replay | Verified | Verified | Verified |
| Gateway REPORTDATA binding | Full `workload_keyset_digest` + client nonce (§3.2) | Signing key + client nonce only (compatibility route) | Signing key + client nonce only (compatibility route) |
| Keyset metadata (`not_after`, `subject`, `tls_public_keys`) | Hardware-bound in quote | Self-asserted (not bound in quote) | Self-asserted (not bound in quote) |
| secp256k1 dstack-KMS key custody chain + RTMR3 `app-id` | Verified against pinned roots/app IDs | Verified against pinned roots/app IDs | Verified against pinned roots/app IDs |
| Gateway `app_compose` digest (`MRConfigID`) | Verified (Sigstore searches cover images that require provenance, with failures allowed and no digest allowlist) | Verified (Sigstore searches cover images that require provenance, with failures allowed and no digest allowlist) | Verified (Sigstore searches cover images that require provenance, with failures allowed and no digest allowlist) |
| Gateway TLS SPKI pinning | Verified & pinned (`tee.redpill.ai`) | Not applicable (connects to `api.venice.ai`) | Not applicable (connects to `nano-gpt.com`) |
| Upstream attested sessions | Audited (bounded set) & pinned (`aci_session_ids`) | Not served / not verified | Not served / not verified |
| Signed per-request receipts + `X-ACI-Keyset-Digest` | Required for successful completion. Stream delivery precedes receipt verification | Not served / not verified | Not accessible (reseller API key) |
| Relayed NVIDIA GPU SPDM/EAT evidence | None in report | Verified when present; omitted in November 2026 samples | Verified when present (empty `evidence_list` fails) |

Key verified cryptographic bindings:
- **Gateway hardware and freshness:** Intel TDX quote signature, certificate chain, debug-bit rejection, and RTMR0–3 event-log replay authenticate the gateway VM and its `"app-id"` and `MRConfigID` (which binds `sha256(app_compose)`). Freshness comes from the client nonce in REPORTDATA (plus echoed nonce on Venice and GPU EAT nonce on NanoGPT).
- **Key custody and expiry:** The workload keyset digest recomputes over JCS-canonicalized JSON, the signing key belongs to the keyset, the two-signature dstack-KMS chain recovers an accepted KMS root over the authenticated `app_id`, a non-null keyset `subject` must restate that `app_id`, and keysets are rejected past `not_after`, without a valid `not_after`, or >365 days ahead (ACI/1 §3.1).
- **Direct channel and receipts (Phala Cloud):** The TLS certificate key of `tee.redpill.ai` matches the hardware-bound keyset entry and `downstream_tls_binding`; teep requires a matching `X-ACI-Keyset-Digest` and verifies the receipt against the pinned sessions before reporting success. HTTP 200 alone does not establish either check. The [standalone probe](../../internal/verify/receipt.go) defers the receipt factor if the response fails the digest or media type check. If the [relay fails](../providers/phalacloud/stream_endings.md) after delivery for a reason independent of the client, teep tries to finish the read and check the receipt against the bytes it read. The client can receive content even if verification fails.
- **Gateway compose policy (when set):** With `gateway_compose_hash_allow` or `gateway_compose_template_allow` set, `gateway_compose_binding` also limits which compose the gateway may run (the keys are in [measurement allowlists](../measurement_allowlists.md)). The template rule accepts a release when the template, the launcher digest, the Intel TDX module (MRSEAM) and the gateway OS (MRTD, RTMR1, RTMR2) are listed, the quote is valid, and GitHub shows the source commit on `refs/heads/main` at or after `gateway_min_commit`. Its limits are in [Verifier Policy and Enforcement Gaps](#verifier-policy-and-enforcement-gaps).

---

## Detailed Gap Analysis

### Shared Gateway and Hostname Evidence

- **Venice (2026-11-13 fixtures):** Two models with different upstream vendors (`e2ee-glm-5-2-p` → `z-ai/glm-5.2`, `e2ee-gpt-oss-120b-p` → `openai/gpt-oss-120b`) return the same `workload_keyset_digest`, signing key, TLS binding, and `app_compose` (both fixtures omit GPU evidence).
- **Phala Cloud & NanoGPT:** In the historical 2026-10-29 captures ([`422be60c`](https://github.com/13rac1/teep/commit/422be60c), [`40e98537`](https://github.com/13rac1/teep/commit/40e98537)), `tee.redpill.ai` (`qwen/qwen3.8-27b`) and `nano-gpt.com` (`TEE/gemma-4-26b-a4b-uncensored`) shared the exact same keyset digest and `app_compose` (`sha256` `aa767dbc…`). In current fixtures, the 2026-12-29 Venice capture, the 2026-11-13 NanoGPT capture, and the 2026-12-10 and 2026-12-16 Phala Cloud canonical captures all verify against the same KMS root and gateway `app_id` pin set.
- In every capture, the attested VM reports `num_gpus: 0`, `service_capabilities.serving: "aggregator"`, and `source_provenance.repo_url` naming `Dstack-TEE/private-ai-gateway`.

| Provider (Capture Date) | Client Connects To | `downstream_tls_binding` Host | TEE-Only Hostname? |
| --- | --- | --- | --- |
| Venice (2026-08-26) | `api.venice.ai` | `api.redpill.ai` | No |
| Phala Cloud (2026-10-29) | `tee.redpill.ai` | `tee.redpill.ai` | Yes |
| NanoGPT (2026-10-29) | `nano-gpt.com` | `api.redpill.ai` | No |

The relay responses reported `api.redpill.ai`. Clients cannot authenticate this field or observe which hostname the relay uses for inference or whether it sets `aci_verified`.

### Inference Host and Upstream Gaps

- **Unattested inference host, dynamic routing, and session audit limits:** Venice and NanoGPT return no upstream session evidence, and the live gateway `app_compose` seeds `gateway-upstreams` as `[]`, pulling routing dynamically every 300 s (`upstream_pull`) or accepting updates via `PUT /v1/admin/upstreams` (guarded by an unmeasured `admin_token`), while middleware consults an unmeasured `control_url` (see [ACI/1 Specification, Gap 3](aci_specification.md#gap-3-the-routing-configuration-is-not-part-of-the-measurement)). On Phala Cloud, auditing and pinning a bounded session set ensures requests route only to verified sessions, but:
  - Sessions are gateway-challenged snapshots rather than answers to the client's nonce ([ACI/1 Specification, Gap 1](aci_specification.md#gap-1-upstream-evidence-is-a-snapshot-not-an-answer-to-the-client)).
  - For Phala model CVMs, RTMR1–2 are checked only for dstack 0.6 release images (no policy for RTMR0, RTMR3, dstack 0.5 RTMRs, compose content, or container images); Chutes RTMR0 is allowed to fail (see [Sek8s Integrity Chain](sek8s_integrity.md)); no Sigstore, Proof of Cloud, or NRAS check runs per session.
  - A session of `private-ai-verifier/near-ai-gateway/v1` covers the NEAR AI gateway, which forwards each request to a model host: teep verifies the gateway's quote, MRSEAM, REPORTDATA, event log and compose binding, and its MRTD, RTMR1 and RTMR2 as those of the dstack-0.5.15 release image (not its RTMR0, compose content or container images), but the evidence holds nothing on the model host or its GPUs, so the audit checks no GPU for it. teep pins such a session only when the session list holds no session of a model host; a model host session that teep refuses blocks the model. Such a model is then served through a model host that no evidence covers: `aci_session_host_attested` fails for it and is allowed to fail by default, so each report states the gap.
  - A Phala Cloud model none of whose sessions passes the audit (for example, every session uses an unsupported verifier type such as `private-ai-verifier/tinfoil/v1`, an unapproved MRTD, or a non-ACI/1 `proxy_image_sha256` channel binding) fails enforced session verification and is blocked. A refused session of a model with at least one verified session is left unpinned ([Phala Cloud attested sessions](../providers/phalacloud/phalacloud_support.md#attested-sessions)).
- **Omitted GPU evidence on Venice and missing CPU-GPU binding:** Relayed GPU evidence cannot be cryptographically bound to an attested inference CPU (see [Hardware Attestation Binding Issues](gpu_cpu_binding.md)). In the 2026-11-13 Venice ACI/1 fixtures (`e2ee-glm-5-2-p`, `e2ee-gpt-oss-120b-p`), responses set `gpu_evidence_omitted: true` with no `nvidia_payload`, removing proof that confidential GPUs served those models.

### ACI encryption suites

[`aci_keyset_binding`](../../internal/attestation/report.go) checks whether
a verified gateway TDX quote binds the client nonce and the digest of the
complete workload keyset. The [canonical verifier](../../internal/provider/aci/canonical.go)
recomputes that digest. Phala Cloud requires this factor. It covers the
advertised encryption suites, receipt keys, TLS keys and expiration.
It does not prove that a key is current or that the KMS derived it.

Venice and NanoGPT compatibility quotes bind the secp256k1 address
and client nonce. Both providers allow `aci_keyset_binding` to fail on
these routes. A relay could replace an unbound key and recompute the
advertised digest. A passing `gateway_tee_reportdata_binding` and
`aci_key_custody` can still authenticate the secp256k1 key. Neither
authorizes encryption to the advertised X25519 key. See
[X25519 custody](dstack_kms_key_custody.md#aci-x25519-custody).

On all ACI/1 routes (compatibility, canonical v2, and canonical v2.1),
`verify` and `serve` enforce `aci_key_custody` by default. If an operator
includes `aci_key_custody` in `allow_fail`, both commands can encrypt only
when the recovered KMS root and measured application ID form an unlisted
pair (and, on canonical v2.1, both the secp256k1 and X25519 role chains
recover the exact same unlisted root and application ID). The report still
shows a failed custody check. The operator loses assurance that an approved
KMS issued the key. A changed signature can also yield a different root, so
successful recovery alone cannot establish a legitimate KMS rotation.

This exception requires a verified gateway quote, client nonce and key
binding, and a verified event log (plus passing `aci_keyset_binding` on
canonical v2.1). Teep must still recover both public keys from the
signatures for the correct key and purpose, match the keyset digest and
signing key, and check that the keyset expires within the next 365 days.

Both [proxy publication](../../internal/proxy/authorization.go) and the
[standalone TLS probe](../../internal/verify/tls_inference.go) also reject
missing or past-expired keysets (`not_after <= now`) through
`ACIKeysetExpired`, independent of `allow_fail`. Because keyset lifetime bounds authorization caching alongside
`AttestationCacheTTL`, a custody exception never extends an expired keyset
or waives a `not_after` more than 365 days in the future. Keyset expiry and
the 365-day maximum are evaluated inside `aci_key_custody` (with hard
admission enforcement for past expiry); teep does not yet report keyset
lifetime as a separate factor.

Scope any custody override to the intended provider. An explicit
`allow_fail` list [replaces the defaults](../../internal/config/config.go),
so include the other failures you intend to allow. Keep custody enforced on
canonical routes whenever the deployed KMS root and application ID are in
the compiled allowlist.

On 25 December 2026 at 18:08 UTC, [three public responses](../../internal/provider/aci/testdata/statement_comparison/)
advertised the same keyset. The collector sent separate random nonces
to `/v1/aci/attestation` on `tee.redpill.ai` and `inference.phala.com`
and to `/api/v1/tee/attestation` on `api.venice.ai` for
`e2ee-qwen-2-5-7b-p`. No request carried credentials. The extracts keep
the quote, keyset, digest, nonce, authority and observation time.

The [offline comparison](../../internal/provider/aci/statement_comparison_test.go)
checks quote signatures and certificate chains at capture time and
recomputes each keyset digest. Only the first two quotes bind the digest
and client nonce; the Venice quote matches the address and nonce layout.
[Canonical suite selection](../../internal/provider/aci/canonical.go)
requires v2.1 whenever the keyset advertises v2.1 alongside other suites.
The extracts cannot verify revocation, gateway policy, custody, session
selection, or which model served a request. A client that trusts only the
Venice route has no independent statement in that response, and teep does
not contact another authority to authorize it.

An explicit `allow_fail` list replaces the format defaults. If it omits
`aci_keyset_binding`, a compatibility report blocks inference and the
standalone probe. The factor does not apply to other attestation formats.

| Captured route | Keyset includes | Recorded exchange | Current encrypted use |
| --- | --- | --- | --- |
| [Phala Cloud standard](../../internal/integration/testdata/current/phalacloud_aci/responses/0001_tee.redpill.ai_v1_aci_attestation.body) | v2 and v2.1 | v2 | Requires v2.1 |
| [Phala Cloud rapid](../../internal/integration/testdata/current/phalacloud_aci_rapid/responses/0001_rapid.inference.phala.com_v1_aci_attestation.body) | v2 and v2.1 | v2 | Requires v2.1, live exchange unconfirmed |
| [Venice GLM compatibility](../../internal/integration/testdata/current/venice_aci/responses/0001_api.venice.ai_api_v1_tee_attestation.body) | v2, v2.1, and v3 | Venice ECDSA | Venice protocol only |

The [canonical client](../providers/phalacloud/phalacloud_support.md#tls-and-e2ee)
requires both signature chains. The default policy permits the separate
failed `aci_x25519_derivation` check. A recorded v2 success cannot prove
v2.1 use. The v2.1 response MAC authenticates each event, but only the
final receipt covers event order. Both statements come from the gateway.

### Changes to the forwarded request

The [Phala Cloud receipt](../../internal/provider/aci/testdata/receipt.json)
from the [10 December 2026 exchange](../../internal/provider/aci/receipt_test.go)
signs three different body hashes for `request.received`,
`middleware.forwarded` and `request.forwarded`. It omits the forwarded
bytes. The gateway reports different bytes at each stage. It cannot tell the client
whether the gateway changed a prompt or only changed routing metadata.

[Teep pins sessions](../../internal/provider/aci/pin.go) in
`provider.aci_session_ids`. The [ACI specification](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/spec/aci.md#L523-L540)
requires the aggregator to consume that constraint before forwarding.
The [router](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/src/aci/upstream/router.rs#L211-L261)
can also replace the model name and apply provider cache settings.
For [PhalaDirect and other supported providers](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/src/aggregator/upstream_config/builders.rs#L106-L121),
the gateway can add a [cache salt](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/src/middleware/cache_salt.rs)
derived with a private key. Even a client that knows the serialization rules
cannot reproduce that field from its request. The capture does not establish
which of these transformations occurred.

[VerifyReceipt](../../internal/provider/aci/receipt.go) checks the signed
response and a pinned session. It checks the received request hash
[when available](../providers/phalacloud/phalacloud_support.md#receipts).
It requires a different final hash because the gateway must remove the
session pin. It rejects ambiguous attempts and requires the signed upstream
model to match the request model.

[Teep checks the final hash](../../internal/provider/aci/transformation.go)
against the expected request after session pin removal. Other changes fail
`aci_request_transformation_verified`. Phala Cloud allows this failure by
default. A gateway that adds instructions or tool definitions can therefore
change a request without blocking the response. An unknown serialization
can produce the same finding. Enforcing the factor blocks both cases for
buffered responses. For streams the check happens after delivery.
The [dashboard](../api_support.md#response-checks) records a verified
receipt and a failed transformation separately. A receipt for one
exchange gives no assurance about later requests.

A match binds the gateway's signed statement to one expected body. It
detects added tools in that body only if the gateway reports the exact
forwarded bytes. It cannot exclude separate tool calls, extra requests, or a
false statement by a compromised signer. The analogous [Tinfoil router risk](tinfoil_cloud_integrity.md#gap-2-ehbp-terminates-at-the-router-and-expands-the-trusted-computing-base)
also requires evidence of which helpers ran. Current Venice compatibility
routes provide no receipt.

### Compatibility session and receipt evidence

On Venice and NanoGPT compatibility routes, the gateway quote cannot
identify a verified session for this request. Teep reports failures of
`aci_session_verified` and `aci_session_host_attested` at verification.
A valid gateway signature or GPU report cannot identify the serving host.

After a completed exchange, `aci_receipt_verified` fails because teep has
no verified receipt for that response. Without a signed
`request.forwarded` hash, `aci_request_transformation_verified` also
fails. The client cannot distinguish serialization changes from added
instructions or tool calls. Successful decryption proves neither claim.

Both providers allow these four failures by default on compatibility
routes. Requiring any one blocks dispatch because these routes have no
verified session or receipt path. See [exchange results](../api_support.md#compatibility-response-checks).

### Relay and Compatibility-Route Gaps

- **Self-asserted keyset metadata on compatibility routes:** On Venice and NanoGPT, REPORTDATA binds only the signing key and client nonce, so `not_after`, `subject`, and `tls_public_keys` are not hardware-bound. A relay (or TLS-position attacker defeating WebPKI/CT) can rewrite `not_after` and recompute the digest without detection, though the E2EE key itself stays bound by REPORTDATA and key custody. `downstream_tls_binding` is in `attestation.evidence` outside both the keyset digest and custody chain, so it is self-asserted on all compatibility routes.
- **Unattested relay TLS and NanoGPT plaintext exposure:** Venice (`api.venice.ai`) and NanoGPT (`nano-gpt.com`) terminate client TLS on unattested provider servers. NanoGPT does not forward E2EE v2 (recorded in the 2026-11-13 NanoGPT manifest): live E2EE v2 requests returned plaintext SSE chunks (refused by E2EE validation), consistent with NanoGPT stripping E2EE v2 headers or bypassing the gateway. Until NanoGPT forwards E2EE v2, NanoGPT ACI/1 runs plaintext by default.
- **Unauthenticated E2EE responses and inaccessible reseller receipts:** E2EE v2 encrypts each response field with a fresh ephemeral key and public associated data (without binding `X-Client-Pub-Key`, `e2ee-v2` §6), so a relay can forge, drop, reorder, or redirect responses — forged fields still pass E2EE decryption, and stream-ID pinning and `[DONE]` checks detect only accidental errors — unless receipts are verified ([ACI/1 Specification, Gap 2](aci_specification.md#gap-2-no-role-for-an-intermediary-that-is-not-an-aci-service)). Venice's custom E2EE likewise has no associated data, allowing Venice to replace `X-Venice-Tee-Client-Pub-Key`, read responses, and re-encrypt them. End users cannot fetch receipts on NanoGPT because ACI/1 §7.6 ties receipts to NanoGPT's API key.
- **Delivery before receipt verification.** A client disconnect can leave teep with only a prefix. If the bounded drain succeeds, teep can still verify the complete response against its receipt. See [ACI/1 Specification, Gap 7](aci_specification.md#gap-7-stream-integrity-before-receipt-verification).

### Verifier Policy and Enforcement Gaps

- **Compiled-in KMS root and gateway app ID pins:** Accepted identities are compiled-in pairs of a dstack-KMS root and a gateway app ID from earlier live attestations, and a root is accepted only with the app ID of its own pair (`aci.GatewayPins`); whoever controls that list controls which KMS a verifier accepts for all three providers. The 2026-11-12 pair (`app_id` `89c51ab8…`, root `02a335ae…`) was checked once manually against Phala's Base KMS contract at block 56,649,485. The two dstack-0.6.7 pairs (root `026f8ca0…` with `app_id` `62cd9121…` and `6d86f662…`) were checked once against Phala's Fast Ethereum KMS contract at block 26,639,461: `kmsInfo()` returns the root, and a Safe (`0x1F2309c1…`, 2 of 3) owns both app contracts and allows the compose hash of each release. `registeredApps()` is true for both, but any account can register an app (`registerApp` in `DstackKms.sol` at dstack `cff41d01`), so it shows no approval. The KMS contract has another owner (`0x3926658a…a663`, read on 2026-12-16), which alone sets the OS images that receive keys (`allowedOsImages`) and can upgrade the contract (`DstackKms.sol`). `6d86f662…` comes from the `gateway-stable-2026-12-19` release, and live attestation of `tee.redpill.ai` showed it on 2026-12-21 (observed live; its capture comes with the next weekly capture). The 2026-08-25 pair was not checked against a contract and is still accepted. The quote in `kmsInfo()` of both contracts is empty; `rootEpoch(0)` of each names an evidence file of the KMS that generated the root, whose report data binds the two root keys, and teep does not fetch it. Neither that evidence, the KMS CVM's serving quote, nor on-chain contract state is verified at runtime (see [Dstack KMS Key Custody, Baseline 2](dstack_kms_key_custody.md#baseline-2-publish-dstack-kms-getmeta-evidence-and-pin-the-kms-root)).
- **Build-in-TEE supply-chain hazard and unverified gateway compose:** In the live `app_compose` of the 2026-11-19 Phala Cloud capture ([`ee76948`](https://github.com/13rac1/teep/commit/ee76948)), `ghcr.io/redpill-ai/private-ai-launcher` clones `PRIVATE_AI_GATEWAY_REPO_COMMIT` and runs `entrypoint.sh` at boot, installing `build-essential` and `rustup` via `apt-get` at runtime and compiling with the upstream Rust stable channel (`entrypoint.sh:37-53, 75-120` in `Dstack-TEE/private-ai-gateway@55d2bb35`, which itself logs `"WARNING: dev-grade trust path"` at lines 97–101). Even if verifiers pin the launcher digest and repo commit, the executed binary depends on unpinned runtime packages. The gateway quote binds the compose through `MRConfigID`. The seven [listed gateway repositories](../../internal/provider/aci/policy.go) require compose binding alone. [Image selection](../../internal/attestation/compose_images.go) skips their Sigstore lookups. The default policy does not pin those image digests or verify `source_provenance`. Operators can [pin the compose or its template](../measurement_allowlists.md) to constrain the launcher image. The template rule also checks the gateway source commit against the configured minimum and the main branch. These checks cannot attest the Privatemode proxy independently. See [Dstack Integrity Chain](dstack_integrity.md) and [Dstack KMS Key Custody, Gap 2](dstack_kms_key_custody.md#gap-2-unverified-authorization-policy-and-unauthorized-container-releases).
- **Format downgrade from host-attested to gateway-only:** Because the verification policy is chosen by the parsed attestation format, a provider without a per-model expected-format pin can switch a dstack host-attested model to a genuine ACI/1 gateway report on any response, selecting the gateway policy (a third party cannot do this without the real gateway's quote over the client nonce).
- **Gateway measurement churn and unmeasured `user_config`:** In the 2026-11-19 Phala Cloud capture ([`ee76948`](https://github.com/13rac1/teep/commit/ee76948)), the gateway's unverified `vm_config` names `dstack-0.5.12` (`os_image_hash` `8db40cb23008…`); MRTD, MRSEAM, RTMR1 and RTMR2 come from compiled allowlists (allowed to fail until verifiers can verify allowlist updates without a release), and RTMR0 has no allowlist values. Additionally, the gateway's measured `pre_launch_script` writes root `authorized_keys` (and a root password) from `user_config` and from environment variables (`DSTACK_ROOT_PUBLIC_KEY`, `DSTACK_AUTHORIZED_KEYS`, `DSTACK_ROOT_PASSWORD`). In `Dstack-TEE/dstack@f76d3436`, `dstack-util` copies and links `user_config` from the host-shared directory as opaque application data (`dstack-util/src/system_setup.rs:359, 1208-1212, 1517-1528, 3601`) and never extends it into RTMR3 (confirmed absent from the RTMR3 event log of that capture). In dstack's OS build profiles at `f76d3436`, `openssh-server` is installed only in `dev` profiles (`os/yocto/layers/meta-dstack/recipes-core/images/dstack-rootfs-dev.inc:1` and `os/mkosi/mkosi.profiles/prod/mkosi.conf:62` vs. `dev/mkosi.conf:9`), not `prod`. Whether a gateway image omits `sshd` therefore rests on its boot measurements: a `dev` image would enable root SSH from unmeasured `user_config` or environment variables. For a dstack 0.6 image, RTMR2 measures the kernel command line, which holds the hash of the root file system, so the RTMR2 list of the default gateway policy refuses a `dev` image under `gateway_tee_boot_config` (see [Measurement Allowlists](../measurement_allowlists.md#mrtd--virtual-firmware-image)); that factor is allowed to fail by default, so teep reports such an image but does not block it.

- **The gateway compose template rule proves publication of the source, not its content:** With `gateway_compose_template_allow`, teep requires an approved TDX module (MRSEAM) and guest measurements (MRTD, RTMR1 and RTMR2) before it checks publication. Teep requires GitHub to report the candidate as an ancestor of `refs/heads/main` and the configured minimum as an ancestor of the candidate. Equality is valid in each check. Teep trusts GitHub for this branch history. A party that can push to `main` of `Dstack-TEE/private-ai-gateway`, or that controls the launcher image build, can publish a commit that reads requests, or rebuild the launcher, which builds the gateway from the commit at boot; the gateway then passes the rule with no change of the teep table. The rule does not show that anyone reviewed the commit or that it is the newest: every commit after the minimum passes, including each intermediate commit of a pull request merged with a merge commit. The launcher digest is listed, but the launcher image has not been rebuilt from source to that digest. The template fixes the text of the pre-launch script, not the values it reads: each of the eleven recorded composes (`testdata/aci_gateway`) appends the `ssh_authorized_keys` of `/dstack/user_config` to `/home/root/.ssh/authorized_keys`, and writes `DSTACK_ROOT_PUBLIC_KEY` and `DSTACK_AUTHORIZED_KEYS` there when set, and these values are not part of the app_compose, so neither the template nor MRConfigID fixes them. The template does fix `allowed_envs`: the composes first seen from 20 Oct on, except that of 22 Oct, do not allow `DSTACK_ROOT_PUBLIC_KEY`, and a template that allows it again is a new template. A genuine quote is needed before teep sends a GitHub request, but the host sets MRConfigID, so the operator can still make teep ask about distinct commits; teep keeps each refusal for one minute and stops at a rate limit answer, and an unconfirmed commit fails.

---

## Remediation

These fixes are complementary and divide by owner.

### Provider-Side Changes

- **Ship a pre-built, digest-pinned aggregator image (Gateway):** Replace the runtime build-in-TEE `private-ai-launcher` (`apt-get` + `rustup`) with a pre-built, digest-pinned aggregator image (as `entrypoint.sh:49-53` recommends) so `MRConfigID` commits directly to the executed gateway binary.
- **Expose attested sessions and receipts to end users (Venice, NanoGPT):** Forward attested session lists and signed receipts with proof of TEE-only forwarding so clients can audit and pin TEE upstreams as on Phala Cloud.
- **Deploy E2EE v2.1 and forward E2EE unchanged (Gateway, Venice, NanoGPT):** The November 2026 Venice fixtures advertised only `["2"]`. Demonstrate an authenticated E2EE v2.1 exchange (binding the client's reply key and clear fields; see [ACI/1 Specification, Remediation](aci_specification.md#remediation)), and preserve E2EE v2/v2.1 request and response headers through Venice and NanoGPT relays so models serve with authenticated E2EE enabled.
- **Emit canonical ACI/1 §3.2 REPORTDATA (Venice, NanoGPT):** Relay `/v1/aci/attestation` (binding `workload_keyset_digest`) so `not_after`, `subject`, and `tls_public_keys` are hardware-bound.
- **Include GPU evidence consistently (Venice):** Maintain coverage of `nvidia_payload` on Venice ACI/1 models so GPU verification can be enforced.
- **Authenticate streams incrementally (Gateway / ACI/1):** Add per-chunk stream authentication or partial-stream receipts on cancellation (see [ACI/1 Specification, Remediation](aci_specification.md#remediation)).

### Verifier-Side Changes

- Extend the [transformation check](#changes-to-the-forwarded-request) only for independently reproducible rules. A provider that adds private fields needs a verifiable binding to the user-controlled fields.
- **Corroborate KMS root, KMS attestation, and gateway app ID on-chain:** Pin the on-chain contract address and chain ID (read finalized state via multi-RPC quorum, fail closed, governed like online collateral) and check each pinned pair of KMS root and `app_id` against it. To fully close KMS custody, also verify the KMS CVM's own bootstrap/serving attestation and authorized `compose_hash`es (see [Dstack KMS Key Custody, Baseline 2](dstack_kms_key_custody.md#baseline-2-publish-dstack-kms-getmeta-evidence-and-pin-the-kms-root) and [Path B](dstack_kms_key_custody.md#path-b-keep-shared-kms-e2ee-keys-constrain-dstack-kms-in-the-tcb)).
- **Pin expected attestation format per model:** Prevent a provider from silently downgrading a host-attested dstack model to gateway-only ACI/1 reporting.
- **Verify gateway compose images, prod-only OS measurements, and signed provenance:** Pin expected gateway container digests, signed provenance, and prod-only `os_image_hash` / boot measurements independently of model-tier compose verification so a `dev` dstack image with `sshd` cannot be substituted to turn unmeasured `user_config` into root SSH access.
- **Verify receipts during replay re-verification:** Extend Phala Cloud receipt verification from live verification to offline/replay re-verification.

### Rollout Summary

| Change | Owner | Impact |
| --- | --- | --- |
| On-chain KMS root + app ID corroboration (with KMS quote check) | Verifier | Authenticates the trust root for all three ACI/1 providers |
| Per-model expected-format pin | Verifier | Prevents silent downgrade from host-attested to gateway-only |
| Pre-built aggregator image and verifier image provenance | Gateway + Verifier | Prevents unverified runtime-built gateway code |
| Gateway E2EE v2.1 + canonical §3.2 REPORTDATA, TEE-only hostname, E2EE forwarding, sessions/receipts | Gateway + Providers (Venice, NanoGPT) | Prevents response-key substitution and gives Venice and NanoGPT the same verification properties as Phala Cloud |

---

## References

- **ACI/1 specification and gateway source:** [`spec/aci.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/aci.md), [`spec/e2ee-v2.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/e2ee-v2.md), and [`entrypoint.sh`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/entrypoint.sh#L37-L120) at `55d2bb35`; earlier spec reads at [`dd333b24`](https://github.com/Dstack-TEE/private-ai-gateway/blob/dd333b24324a96468bc19137fbcf6c45aeecc366/spec/aci.md) and [`8d0018f8`](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md); multipart constraint endpoints at [`673efd09`](https://github.com/Dstack-TEE/private-ai-gateway/commit/673efd09c2571f08049d180fa39f5e6b59462ba2)
- **Dstack OS image and `user_config` source (`Dstack-TEE/dstack` @ `f76d3436`):** [`dstack-util/src/system_setup.rs`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L359) (`user_config` host copy at 359, opaque read at [1208–1528](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L1208-L1528), symlink at [3601](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L3601)), [`dstack-rootfs-dev.inc`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/os/yocto/layers/meta-dstack/recipes-core/images/dstack-rootfs-dev.inc#L1), [`mkosi.profiles/prod/mkosi.conf`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/os/mkosi/mkosi.profiles/prod/mkosi.conf#L62), and [`mkosi.profiles/dev/mkosi.conf`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/os/mkosi/mkosi.profiles/dev/mkosi.conf#L9) (`openssh-server` present only in `dev` profiles)
- **Related gap documents:** [ACI/1 Specification: Assurance Limits and Deployment Requirements](aci_specification.md), [Dstack KMS Key Custody: Unverified Key-Release Authority and Shared Secrets](dstack_kms_key_custody.md), [Dstack Integrity Chain: In-Band Discovery Gap](dstack_integrity.md), [NEAR Cloud Gateway Integrity: Direct Retirement, Gateway Plaintext, and Partial Backend Admission](near_gateway_integrity.md), [Hardware Attestation Binding Issues and Mitigations](gpu_cpu_binding.md), [Sek8s Integrity Chain](sek8s_integrity.md)
- **Provider documents:** [Phala Cloud](../providers/phalacloud/phalacloud_support.md), [NanoGPT](../providers/nanogpt/nanogpt_support.md), [Measurement Allowlists](../measurement_allowlists.md), [API Support](../api_support.md#phala-cloud-and-nanogpt-aci1-private-ai-gateway)

---

## Teep Status

ACI/1 supplies no image digests for the inference host. The report
therefore fails `build_transparency_log`, `provider_signer_recognition`,
`component_signature_recognition` and `sigstore_verification` even if
all gateway images pass or require only compose binding. Each factor
reports the gateway failure first if one exists. Otherwise it identifies
the missing host evidence and includes the gateway result. Signed model
rules for another format do not require a Rekor lookup for a gateway
whose images require only compose binding. The default
ACI policy allows these failures.

The [ACI parser](../../internal/provider/aci/aci.go) verifies the gateway
quote from `attestation.evidence.quote`. If a compatibility response also
has `intel_quote`, that field must repeat the nonempty nested quote.
Teep rejects a conflicting, empty or null copy before it applies
`allow_fail`. A matching echo adds no evidence about the inference host.
The [canonical report](../../internal/provider/aci/canonical.go) has no
top-level echo.

Teep checks the optional `service_capabilities.tee_only` and
`gpu_evidence_omitted` flags and the hexadecimal syntax of
`attestation.source_provenance.build_output_sha256`. A response with
`service_capabilities.tee_only` set to `false` fails closed at parse time,
while `true` is schema-checked only and never proves that a TEE ran the model.
`gpu_evidence_omitted` must agree with the presence of a nonempty payload;
teep verifies GPU evidence separately, and the gateway quote does not
authenticate the claimed build output or establish
[CPU and GPU binding](gpu_cpu_binding.md).

Replaying the [Venice ACI/1 compatibility fixture](../../internal/integration/testdata/current/venice_aci/)
in [venice_aci_test.go](../../internal/integration/venice_aci_test.go)
under default policy produces 21 allowed failures and zero enforced failures:

| Allowed failures | Consequence |
| --- | --- |
| `tee_quote_present`, `tee_quote_structure`, `tee_cert_chain`, `tee_quote_signature`, `tee_debug_disabled`, `tee_reportdata_binding` | No inference host quote establishes host identity, debug state, or key binding. The gateway quote authenticates only the gateway key. |
| `aci_keyset_binding`, `aci_backend_named`, `aci_session_verified`, `aci_session_host_attested`, `aci_receipt_verified`, `aci_request_transformation_verified` | The compatibility quote omits the keyset digest, and compatibility routes expose no verified backend sessions or signed response receipts. |
| `compose_binding`, `cpu_id_registry`, `cpu_gpu_chain`, `measured_model_weights` | The model echo cannot prove backend selection, host software, CPU registration, GPU location, or loaded weights. |
| `build_transparency_log`, `component_recognition`, `provider_signer_recognition`, `component_signature_recognition`, `sigstore_verification` | No inference-host model repositories are attested. All seven listed gateway repositories in [gateway policy](../../internal/provider/aci/policy.go) use `ComposeBindingOnly`, which binds compose bytes without verifying publisher signatures. |

On that fixture, `response_schema`, `gateway_tee_reportdata_binding`,
`aci_key_custody`, `gateway_tee_tcb_current`, `gateway_tee_tcb_not_revoked`,
and the NVIDIA GPU factors pass, while the advertised `2.1` suite and
`tee_only: true` fields remain unauthenticated on compatibility routes. See
[Venice provider support](../providers/venice/venice_support.md).

Teep verifies the gateway quote against Intel PCS separately from any
inference host quote. Only `UpToDate` passes the currency check. The
revocation check requires verified collateral including the PCK revocation
list and a recognized TCB status other than `Revoked`. Intel verification
can reject an outdated platform before it returns a status. Missing or
invalid online collateral fails both factors. Such a failure does not prove
revocation. Explicit offline verification skips both checks.

| Verification Area | Enforced / Default Behavior | Allowed Failures & Pending Work |
| --- | --- | --- |
| Gateway TDX & identity | The five gateway quote chain factors (`gateway_tee_quote_present`, `gateway_tee_quote_structure`, `gateway_tee_cert_chain`, `gateway_tee_quote_signature`, `gateway_tee_debug_disabled`), `gateway_compose_binding`, `gateway_event_log_integrity`, `gateway_tee_reportdata_binding`, `gateway_tee_tcb_current`, `gateway_tee_tcb_not_revoked` and `aci_key_custody` are enforced fail-closed; empty `evidence.quote` rejected at parser; missing verified gateway TDX fails `evidence_verified` (cannot be allowed). | `gateway_cpu_id_registry`, `gateway_tee_measurement` (`aci.GatewayMeasurementPolicy`), `gateway_tee_hardware_config`, `gateway_tee_boot_config` in `ACIDefaultAllowFail`; `aci.GatewayImages` image digests/provenance not enforced (`component_recognition` in `ACIDefaultAllowFail`). |
| Nonce & keyset expiry | `nonce_match` / `gateway_nonce_match` enforced on Venice; `teep serve` and `teep verify` reject missing or expired keysets from `not_after` on. Keysets with `not_after` more than 365 days ahead are always rejected by `aci_key_custody` and cannot be waived via `allow_fail` (see [custody policy](#aci-encryption-suites)); Phala Cloud enforces `X-ACI-Keyset-Digest` on HTTP 200. | `nonce_match` / `gateway_nonce_match` allowed on NanoGPT & Phala Cloud (no echoed nonce); `X-ACI-Keyset-Digest` unchecked on Venice & NanoGPT (`ACIKeysetDigest` empty on compatibility route). |
| Compatibility routes | The gateway key must match the quote for encrypted traffic. | Venice and NanoGPT allow the [session, host, receipt and transformation failures](#compatibility-session-and-receipt-evidence) by default. |
| Inference host & GPU | Phala Cloud enforces `aci_session_verified` (bounded fetch + `aci_session_ids` pinning) and `aci_receipt_verified` (`teep serve` + `teep verify`). NanoGPT enforces `nvidia_signature` and `nvidia_nonce_client_bound`. | Core host `tee_*` (11 factors), `intel_pcs_collateral`, `measured_model_weights`, `event_log_integrity`, `cpu_id_registry`, `cpu_gpu_chain`, `aci_backend_named`, `compose_binding`, `component_recognition` in `ACIDefaultAllowFail`. Venice adds `nvidia_signature` and `nvidia_nonce_client_bound` (`VeniceACIDefaultAllowFail`); Phala Cloud allows GPU factors (`PhalaCloudACIDefaultAllowFail`). The session audit does not move the host factors out of the allow-fail list: it checks other evidence with other policies (built-in measurement lists, the session nonce), and `aci_session_verified` lists those checks in its detail. |
| E2EE & channel | `registry.New` sets `E2EEKeyBoundByACIGateway` for Venice, Phala Cloud, and NanoGPT, so `Provider.GatewayBindsE2EEKey` routes E2EE key binding of an ACI/1 response through `gateway_tee_reportdata_binding`. Phala Cloud enforces `tls_key_binding` (`tee.redpill.ai`) and E2EE v2.1 or v2 on authenticated keysets (`aci.E2EE`, `e2ee.ACIv2Session`, refusing requests before sending when free text appears in unsupported fields such as tools, functions, prediction, or a JSON schema). Venice uses `internal/e2ee/venice.go`. | NanoGPT E2EE off by default until NanoGPT forwards E2EE v2; receipt verification pending for `teep verify --reverify`. |
| Schema & parser | NanoGPT's `all_attestations` is accepted only with exactly one entry equal to the top-level fields (`aci.go`, `checkAllAttestations`); unknown fields reported in allowed `response_schema` (preserved inside `workload_keyset` digest); case-colliding JSON member names refused (except inside Chutes session evidence, where `e2e_pubkey` must still hash to REPORTDATA channel binding); `supported_multipart_constraint_endpoints` shape-checked (≤16 clean paths, unused). | None; parser rejects ambiguous JSON fail-closed. |

Implementation and replay tests: `internal/provider/aci/aci.go`, `internal/provider/aci/keyset.go`, `internal/provider/aci/policy.go`, [Venice ACI/1 replay tests](../../internal/integration/venice_aci_test.go), [gateway ACI/1 replay tests](../../internal/integration/gateway_aci_test.go), and [Phala Cloud canonical ACI/1 replay tests](../../internal/integration/phalacloud_canonical_test.go).
