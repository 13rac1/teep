# ACI/1 Specification: Assurance Limits and Deployment Requirements

The ACI/1 protocol attests an aggregator gateway and signs per-request receipts, but it does not require client-challenged upstream evidence, measured routing configuration, a reseller role, release-rollback ordering, or a standard key-custody profile. Without deployment-level additions, clients cannot verify where prompts are routed, whether an upstream changed since its last snapshot, or which key-release authority governs the gateway.

> **Audited specification:** [`spec/aci.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/aci.md) and [`spec/e2ee-v2.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/e2ee-v2.md) of `Dstack-TEE/private-ai-gateway` at commit `55d2bb35` (version `aci/1`, draft). For live deployment assessments (Venice, Phala Cloud, NanoGPT), see [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](aci_gateway.md).

## The Problem

An ACI/1 aggregator sits between a client and one or more upstream inference machines. The client attests the aggregator directly, while the aggregator attests upstream machines on its own schedule and forwards requests to them. This design routes across heterogeneous backends and handles failover without per-request upstream quote generation or gateway rebuilds, at the cost of leaving routing policy, upstream freshness, and custody outside the protocol. The remediations below preserve dynamic routing while adding client-challenged proofs, measured routing bounds, and standard custody profiles. Today, three groups of assurance limits remain outside the specification:

- **Data and routing exposure:** Upstream evidence is a gateway-recorded snapshot rather than an answer to the client's challenge, routing configuration is unmeasured, capability advertisements sit outside the hardware quote, and the protocol defines no role for a reseller intermediary.
- **Trust and lifecycle governance:** The specification defines no release ordering or withdrawal channel to prevent rollback to older vulnerable releases or revoke leaked keys, and no standard way to discover and authenticate the key-release service.
- **Integrity, stated limits, and sizing:** Streamed content can reach the user before receipt verification, upstream session lists have no size or count bound, and hardware CPU-GPU binding, model-weights proofs, and independent receipt timestamps remain out of scope.

When a client follows the protocol and pins the service's TLS key, encryption terminates inside the attested aggregator and the client can restrict forwarding to upstream sessions it verified itself. Each gap below identifies a property that the protocol alone does not guarantee.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Category | Risk | Protocol / Deployment Fix |
| --- | --- | --- | --- |
| [Gap 1: Snapshot upstream evidence](#gap-1-upstream-machine-is-checked-only-periodically) | Data & Routing | Upstream can change after snapshot; client cannot challenge it | [Relay client nonce to upstream or create per-round sessions](#protocol-changes-aci1-specification) |
| [Gap 2: No reseller role & unquoted capabilities](#gap-2-no-role-for-a-reseller-and-unquoted-capability-tampering) | Data & Routing | Relay alters mode, downgrades clients reading unquoted capabilities, and controls receipts | [Quote capabilities, require E2EE v2.1, and define intermediary role](#protocol-changes-aci1-specification) |
| [Gap 3: Unmeasured routing config](#gap-3-routing-configuration-is-not-part-of-the-measurement) | Data & Routing | Operator redirects prompts to arbitrary or non-TEE upstreams | [Measure routing config; optionally encrypt directly to upstreams](#protocol-changes-aci1-specification) |
| [Gap 4: No rollback order or deny-list](#gap-4-operator-can-re-deploy-a-superseded-release) | Trust & Lifecycle | Operator re-deploys vulnerable release; leaked keys stay valid | [Add monotonic release order, key lifetime cap, and deny-list](#protocol-changes-aci1-specification) |
| [Gap 5: No standard custody profile](#gap-5-no-standard-way-to-authenticate-the-key-service) | Trust & Lifecycle | Unpinned verifier accepts attacker-run service and key authority | [Define custody profiles with authenticated key-service root publication](#protocol-changes-aci1-specification) |
| [Gap 6: Stated ecosystem limits](#gap-6-no-cpu-gpu-binding-model-weights-proof-or-independent-receipt-time) | Integrity & Limits | No CPU-GPU binding, model-weights proof, or independent timestamp | [Bind GPU-CPU, model-signing, and transparency-log extensions](#ecosystem-and-external-extensions) |
| [Gap 7: Stream precedes receipt verification](#gap-7-stream-delivery-before-receipt-verification) | Integrity & Limits | The client can act on incomplete or reordered content before verification | [Authenticate stream chunks incrementally or receipt cancelled streams](#protocol-changes-aci1-specification) |
| [Gap 8: Unbounded session records](#gap-8-upstream-session-records-have-no-size-limit) | Integrity & Limits | Unbounded session lists force high fetch cost or partial checks | [Bound record size and count; codify shared evidence bundles](#protocol-changes-aci1-specification) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Data and Routing Exposure

#### Gap 1: Upstream Machine Is Checked Only Periodically

- **Exposure:** Customer prompts processed on a next-hop machine whose current state nobody verified.
- **Attacker:** The operator of a next-hop machine that the aggregator forwards prompts to.
- **Attack:** Keep serving traffic from the machine after it changed, inside the window in which the aggregator reuses its last verification of that machine.
- **Current controls:** The client can re-verify the aggregator's saved snapshot, and the specification forbids forwarding to changed material and forbids extending the session expiry.
- **Control gap:** The protocol does not let the client challenge the upstream directly or require the deployment to relay hardware evidence answering the client's own challenge; exposure is bounded only by how often the aggregator verifies again, which the protocol leaves open and the client cannot check.

#### Gap 2: No Role for a Reseller and Unquoted Capability Tampering

- **Exposure:** Every unencrypted prompt, all plaintext E2EE metadata, every response under E2EE v2, modification of unencrypted request fields, forgery or truncation of streamed responses, and exclusive access to the service's signed receipts (which carry an unkeyed hash of the plaintext prompt).
- **Attacker:** A reseller that buys the service under its own account and resells access to end users, or an active network intermediary on an unpinned initial attestation fetch.
- **Attack:** Terminate user TLS connections at its own server and forward requests to the service; change the unquoted serving mode from aggregator to direct so the client skips upstream session verification; and for v2-only clients (or clients selecting an E2EE version from the unquoted capability list instead of the hardware-bound keyset), force E2EE v2 and replace the client's response public key with its own.
- **Current controls:** A client that pins the service's TLS key forces a reseller to pass TLS through, and selecting E2EE v2.1 from the hardware-bound keyset (refusing fallback to v2) hides encrypted prompt text and stops response-key substitution and clear-field tampering.
- **Control gap:** The serving mode and capability advertisement are outside the hardware quote, E2EE v2 remains vulnerable to response-key substitution when selected, and the protocol defines no reseller role — so the service's signed receipt belongs to the reseller's API key rather than the end user's.

#### Gap 3: Routing Configuration Is Not Part of the Measurement

- **Exposure:** Customer prompts routed to any upstream the operator chooses, including a machine without TEE protection on an endpoint that does not require it.
- **Attacker:** The service operator, or anyone holding credentials for its runtime control plane.
- **Attack:** Change the list of upstream machines or model-to-upstream routing while the service runs.
- **Current controls:** A client that verifies upstream sessions itself and pins only accepted sessions causes the attested gateway code to refuse all other upstreams; requesting TEE-only serving excludes non-TEE machines.
- **Control gap:** Routing configuration is outside the hardware measurement, so on TEE-only endpoints without per-session pinning the operator still chooses which TEE upstreams receive prompts; because client encryption ends at the aggregator, the client cannot encrypt a prompt directly to one chosen upstream machine.

### Trust and Lifecycle

#### Gap 4: Operator Can Re-Deploy a Superseded Release

- **Exposure:** Any verifier whose allowlist still accepts an older release sends prompts to a release with a known vulnerability.
- **Attacker:** The service operator.
- **Attack:** After a security fix, re-deploy an older release (its deployment file and container images) on genuine TEE hardware, answering fresh challenges with fresh proofs under unexpired keys.
- **Current controls:** Verifiers can manually remove older releases from their local allowlists.
- **Control gap:** The protocol defines no ordering between releases and no channel to publish withdrawn releases or leaked keys, so older releases and leaked keys remain valid until expiry for every verifier not updated out of band.

#### Gap 5: No Standard Way to Authenticate the Key Service

- **Exposure:** Any verifier that does not know which key service to expect accepts keys from an attacker-run copy of the service and sends prompts to it.
- **Attacker:** Anyone who runs the published service code on genuine TEE hardware under their own key-release service and intercepts the user's connection.
- **Attack:** Present their own copy of the service with keys issued by their own key service.
- **Current controls:** Verifiers pre-configured with the provider's expected key service reject unknown key services.
- **Control gap:** The protocol defines no standard way to discover or authenticate the provider's key service; a verifier that remembers the first key service it sees remains exposed on first contact.

### Integrity, Stated Limits, and Sizing

#### Gap 6: No CPU-GPU Binding, Model-Weights Proof, or Independent Receipt Time

- **Exposure:** Undetectable hardware or weight substitution, or unlogged receipt omission and reordering.
- **Attacker:** The operator of the machine running the model, or the service operator.
- **Attack:** Run the model on a genuine GPU outside the attested CPU TEE, substitute different model weights, or withhold and reorder signed receipts.
- **Current controls:** None.
- **Control gap:** The protocol provides no CPU-GPU cryptographic binding, model-weights proof, or independent receipt timestamping or log; the specification explicitly lists these properties as out-of-scope limits.

#### Gap 7: Stream Delivery Before Receipt Verification

- **Exposure.** The client can act on a partial response before it verifies the order and completeness of the stream.
- **Attacker.** A relay that terminates the client connection or a party that can impersonate the service over TLS.
- **Attack.** With E2EE v2, an intermediary that controls the channel can forge response fields. With v2.1, an intermediary without the request secret can still omit or reorder authenticated objects or end the stream early.
- **Current controls.** A pinned TLS connection excludes intermediaries without the pinned key. For v2.1, teep also [verifies each object before delivery](../../internal/e2ee/aciv21_response.go). A signed receipt lets teep compare the complete response with the bytes the gateway recorded.
- **Control gap.** An object MAC does not establish stream order or completeness. The receipt cannot establish client delivery or detect a dishonest gateway that signs its own altered response. A reseller can hold the only API key authorized to fetch the receipt. See [Phala Cloud receipt handling](../providers/phalacloud/phalacloud_support.md#receipts) for the limits after a client disconnects.

#### Gap 8: Upstream Session Records Have No Size Limit

- **Exposure:** Clients that verify all sessions before sending pay unbounded bandwidth and compute cost, or must verify only a subset.
- **Attacker:** The service operator.
- **Attack:** Publish arbitrarily large or numerous upstream session records for a model.
- **Current controls:** Clients can enforce their own local fetch budget.
- **Control gap:** The protocol sets no size or count bound on upstream session records and does not permit verifying abbreviated list entries without fetching full records.

### Operational Impact

- Because the protocol leaves trusted key services, accepted releases, and withdrawal lists to each verifier, two verifiers can reach conflicting trust decisions for the same service.
- Unbounded upstream session lists force clients to trade verification coverage against latency and bandwidth on every initial attestation.

---

## Technical Background

### Architecture and Trust Hops

```mermaid
flowchart LR
    Client["Client / Verifier"] -->|"TLS + optional E2EE v2"| Reseller["Optional Reseller<br/>(no ACI/1 role)"]
    Reseller -->|"forwards under reseller API key"| Agg["ACI/1 Aggregator TEE<br/>(attested to client nonce)"]
    Client -.->|"Direct path: SPKI-pinned TLS + E2EE v2"| Agg
    Agg -->|"attested session (snapshot)<br/>plaintext or gateway-chosen TLS"| Up["Upstream Inference TEE"]
    KMS["Key Service (e.g., dstack-kms)"] -.->|"issues keys (custody policy)"| Agg
```

### The ACI/1 Chain

- **Workload keyset (§3.1, §3.2):** A service's identity is its receipt-signing, E2EE, and TLS public keys, an optional `subject`, and an expiry `not_after`. The hardware quote's `report_data` is the SHA-256 of a one-line statement binding the keyset digest and the client's nonce (§9.1 step 2).
- **Key custody (§3.3):** Private keys must remain in TEE custody, and *"Verifier policies MUST specify how custody is checked..."* (for the receipt, E2EE, and TLS keys).
- **Aggregator and attested sessions (§1.2, §8, §8.1, §9.2, §5.3):** An aggregator verifies each TEE upstream before serving and connects only over the verified channel, recording an immutable, content-addressed **attested session** snapshot. Clients can list sessions for a model, verify them, and pin accepted ones via `aci_session_ids`.
- **Signed receipts (§7, §7.5):** Each request receives a signed receipt; for aggregators, the receipt carries an `upstream.verified` event citing the admitted session (or a `failed` event with a `reason` and no session), whereas direct services (`serving: "direct"`, §4.1) carry no `upstream.verified` event.

### Assurance Compared with Direct Dstack Attestation

| Property | Direct dstack attestation | ACI/1 aggregator |
| --- | --- | --- |
| TEEs the prompt passes through | One: the workload that runs the model. | Two: the aggregator, then the upstream. The client must accept both. |
| Evidence for the machine that runs the model | A quote that answers the client's nonce. | A session snapshot of evidence the aggregator collected. The client can re-verify it before sending (§9.2), but it does not answer the client's nonce (Gap 1). |
| Choice of the machine that runs the model | The client connects to it. | The aggregator chooses. The client can restrict the choice to sessions it verified (`aci_session_ids`, §5.3). |
| Recency of the service evidence | The client's nonce. | The client's nonce, bound through the §3.2 statement. |
| Key expiry | Not defined by dstack. | `not_after` in the hardware-bound keyset (§3.1, §3.2). |
| TLS keys | Not part of the attestation unless the deployment adds a binding. | `tls_public_keys` in the hardware-bound keyset; a client pins the SPKI (§1.1). |
| Key custody | Per deployment. | Required for every listed key; the verifier policy states how it is checked (§3.3). |
| Per-request record | None. | A signed receipt with hashes of the request, the forwarded bytes and the response (§7). |
| Verified serving | Not applicable: there is no second hop. | Fail closed per request when the endpoint is TEE-only or the request carries `aci_verified` (§1.2, §5.3). |

ACI/1 adds auditable records and keyset rules, while replacing a client-challenged upstream quote with a snapshot the client can re-verify and pin but not challenge. A **direct** ACI/1 service (`serving: "direct"`, §4.1) has no second hop and combines the single-TEE property of the left column with the receipts and keyset rules of the right.

---

## Detailed Gap Analysis

### Gap 1: Upstream evidence is a snapshot, not an answer to the client

**Spec basis:** `spec/aci.md` §1.2, §4, §4.2, §5.3, §7.5, §8, §9.2 step 4.

- **What the spec defines:** A session is *"an immutable snapshot of the verification used to establish that channel"* (§8) that a service *"MAY reuse ... when a successful verification establishes equivalent channel material"* without modifying the session document. `established_at` *"records session creation, not necessarily evidence collection"* (§8). A `verified` event is *"the attested aggregator's assertion"* (§7.5), and deep audit *"does not independently prove a later revalidation or reconstruct the verification round that authorized a particular request"* (§7.5; §9.2 step 4).
- **The gap:** The specification defines no mechanism to carry a client nonce to the upstream or return client-challenged upstream evidence; how the aggregator verifies an upstream is *"verifier-specific and out of scope"* (§1.2).
  - The aggregator's report describes the aggregator's own workload (§4); relaying client-bound upstream evidence is a deployment choice (§4.2) — for example, the checked-in Venice ACI/1 capture of 2026-08-26 ([`venice_aci_e2ee-gpt-oss-120b-p_20260826_010734`](https://github.com/13rac1/teep/blob/2741df3874483ce1e9c0152f662c5e17cfdd2ea4/internal/integration/testdata/venice_aci_e2ee-gpt-oss-120b-p_20260826_010734/responses/0001_api.venice.ai_api_v1_tee_attestation.body)) carried 8 client-nonce-bound GPU entries, whereas later Venice fixtures omit GPU evidence (see [aci_gateway.md](aci_gateway.md#inference-host-and-upstream-gaps)).
  - Session evidence binds the aggregator's nonce (not the client's), and `established_at` does not reveal when the evidence was collected.
- **Verifier limit:** Accepting a session snapshot accepts the aggregator's assertion that the upstream did not change afterward. Session pinning (§5.3) restricts which snapshot applies; it does not make the evidence newer.

### Gap 2: No role for an intermediary that is not an ACI service

**Spec basis:** `spec/aci.md` §1.1, §1.2, §1.3, §1.4 item 9, §3.2, §4, §4.1, §5.1, §5.3, §7.1, §7.4, §7.6; `spec/e2ee-v2.md` §4, §6, §7, §8, §10.

- **What the spec defines:** Reports answer the client's nonce and can be verified regardless of who relays them (§1.3, §3.2, §4). The serving side has only two roles: an ACI service and an aggregator, which *"is itself the client-facing workload"* (§1.2). Clients must send sensitive data only over channels bound to the attested keyset (§1.4 item 9). The `Authorization` header binds receipts to that credential (§5.1), and fetching a receipt requires presenting the same API key that made the request (§7.6). At commit `55d2bb35`, **E2EE v2.1** (`spec/e2ee-v2.md` §10, added in [`dd75d13c`](https://github.com/Dstack-TEE/private-ai-gateway/commit/dd75d13cb8987c17f624833da7cb4979bcb1d21f)) seals a per-request secret and `SHA-256(JCS(body))` to the service key in `X-E2EE-Request-Key` (binding `X-Client-Pub-Key` in AAD) and adds a per-object `e2ee_mac` on responses.
- **The gap:** The specification defines no intermediary or delegation role. A reseller forwarding under its own API key is neither an ACI service nor an aggregator, and its TLS endpoint is not in any keyset (§1.1). Even with E2EE v2.1 added at `55d2bb35`, the E2EE v2 gaps remain exploitable and several intermediary risks stay open:
  - **Unquoted `service_capabilities` and `source_provenance` (§3.2, §4.1, `e2ee-v2` §10.1):** The hardware quote's `report_data` commits only to `workload_keyset_digest` and `nonce` (§3.2), leaving `service_capabilities` (`serving`, `supported_e2ee_versions`, `supported_multipart_constraint_endpoints`) and `source_provenance` unquoted (§4.1 requires — `MUST` — an SPKI-pinned fetch for `supported_multipart_constraint_endpoints`). Under `e2ee-v2` §10.1, the hardware quote covers `workload_keyset` (*"so an intermediary cannot remove a v2.1 entry"*), and a client that finds a v2.1 entry *"MUST NOT fall back"*; thus stripping `supported_e2ee_versions` does not downgrade a §10.1-compliant client, but still downgrades v2-only clients or clients that select the version from the unquoted list. On an unpinned or relayed `GET /v1/aci/attestation`, an intermediary can still flip `serving: "aggregator"` to `"direct"` so a client skips upstream session verification and `aci_session_ids` pinning.
  - **E2EE v2 key substitution (v2-only clients or non-§10.1 version selection):** E2EE v2 does not bind `X-Client-Pub-Key` or clear request fields other than `model` into associated data (`e2ee-v2` §6), and receipts hash the restored body rather than headers (`e2ee-v2` §8). A reseller can therefore substitute its own `X-Client-Pub-Key` so the gateway encrypts every answer to the reseller; only `response.returned` would reveal this.
  - **Inaccessible receipts and unkeyed prompt hashes (§7.4, §7.6, `e2ee-v2` §8 & §10.8):** No mechanism lets end users fetch receipts for requests made under the reseller's API key (§7.6). Moreover, `request.received.body_hash` is an unkeyed SHA-256 of the restored plaintext body, so a reseller holding the API key (or any party with receipt access) can confirm offline guesses of low-entropy encrypted prompts.
  - **Additional protocol caveats:** Receipt retention is *"bounded, implementation-defined"* with no minimum floor (§7.1, §8); multipart `X-ACI-Provider` serving constraints are excluded from receipt body hashes (§5.3); long-lived static service E2EE keys provide no forward secrecy for recorded requests on KMS/key compromise (replies also require the client's private key, `e2ee-v2` §10.8); and in-memory replay state resets across service restarts within the ±300 s window (`e2ee-v2` §7, §10.8).
- **Verifier limit:** A relayed ACI/1 report proves nothing about the reseller's TLS channel or unquoted `service_capabilities`; a verifier that sends over the reseller's own TLS endpoint does so outside the specification. Even on a bound E2EE v2.1 channel through a reseller, the client cannot fetch receipts to authenticate stream ordering or audit which upstream served the request.

### Gap 3: The routing configuration is not part of the measurement

**Spec basis:** `spec/aci.md` introduction, §1.2, §5.3, §7.5, §9.1, §9.2, §9.3 step 6; `spec/e2ee-v2.md` §2.

- **What the spec defines:** ACI/1 *"does **not** define routing policy"* (introduction) and *"standardizes the aggregator's **transparency surface**, not its routing policy"* (§1.2). Fail-closed serving rests on the attested code (§9.3 step 6), and clients can pin verified sessions with `aci_session_ids` (§5.3, §9.1). Client E2EE *"terminates at an aggregator"* (`e2ee-v2` §2) — unlike NEAR Cloud's model-terminated E2EE (see [near_gateway_integrity.md](near_gateway_integrity.md#encryption-modes-on-near-cloud)), ACI/1 defines no way to encrypt directly to an upstream's key.
- **The gap:** The specification requires measuring code, not the runtime configuration that defines available upstreams, model-to-upstream routing, and upstream verification policy. In the reference deployment:
  - In the checked-in Venice capture of 2026-08-26 ([`venice_aci_e2ee-gpt-oss-120b-p_20260826_010734`](https://github.com/13rac1/teep/blob/2741df3874483ce1e9c0152f662c5e17cfdd2ea4/internal/integration/testdata/venice_aci_e2ee-gpt-oss-120b-p_20260826_010734/responses/0001_api.venice.ai_api_v1_tee_attestation.body)), measured `evidence.app_compose` (sha256 `21d93ac7…`) seeds the upstream table as `[]` (`docker_compose_file` lines 194–196, `"then managed at runtime via PUT /v1/admin/upstreams"`, line 193) and reads unmeasured `${VAR}` values for `control_url` and `control_token` (lines 168–171, 186–188); only `tee_only_domains` is statically measured (line 189).
  - In the checked-in `tee.redpill.ai` capture of 2026-10-29 ([`422be60c`](https://github.com/13rac1/teep/commit/422be60c), `app_compose` sha256 `aa767dbc886174737fcc77083851e3dbdea093b976404755a3f5a68c0d9e7992`), `docker_compose_file` keeps the empty seed and runtime admin API (lines 283–287), adds `upstream_pull` fetching routing every 300 seconds (lines 256–261), and measures only the pull URL — not its token or returned content.
- **Verifier limit:** Clients that neither pin sessions nor enforce `aci_verified` cannot tell from the quote where prompts go. On non-TEE-only routes, prompts can reach unverified upstreams; receipts then record `upstream.verified` with `result: "failed"`, a `reason`, and no `session_id` (§7.5) — note that `required: false` alone also appears on best-effort verified serving.

### Gap 4: No order between keysets, and no deny-list channel

**Spec basis:** `spec/aci.md` §3.1, §3.4, §9.1.

- **What the spec defines:** Two reports belong to the same renewal family when their keysets match except for `not_after`, along with equal `tee_type`, source provenance, and policy-verified measured workload (§3.1). Fresh verification of a same-family keyset keeps continuity even with an earlier `not_after`, which *"provides no monotonic version or rollback protection"* (§3.1). Verifiers *"SHOULD reject an implausibly distant `not_after`"* without a specified bound (§3.1), and deny-list distribution is left to deployments (§3.4).
- **The gap:**
  - **Within-family renewal rollback:** For dstack, the measured-workload family term is `sha256(app_compose)`, excluding MRTD, RTMR0–2 (OS image/firmware), and TCB level (§3.1; see [dstack_integrity.md](dstack_integrity.md) for dstack measurement discovery). Unless the verifier's §9.1 policy pins those values, an older renewal can downgrade OS/firmware within the same family; when pinned, same-family renewals carry no security change.
  - **Cross-family security rollback:** Re-deploying an older commit or older keys creates a different family, and the specification defines no monotonic ordering between families, no maximum `not_after` lifetime, and no deny-list format or distribution channel.
- **Verifier limit:** Any verifier whose provenance policy accepts both an older and newer commit accepts the older release, and compromised keysets remain usable until `not_after` for every verifier lacking a deny-list update.

### Gap 5: No standard custody profile

**Spec basis:** `spec/aci.md` §1.3, §3.3, §4.2.

- **What the spec defines:** Private keys must stay in TEE custody — generated in, sealed to, or *"released to it only after successful attestation of an equivalent workload (for example by an attestation-gated KMS)"* (§3.3). Verifier policies must specify trusted TEE roots and custody checks such as dstack KMS validation (§1.3, §3.3, §4.2).
- **The gap:** The specification requires custody checking but defines no standard custody profile: which key-release authority to accept, where its root is published, or how verifiers authenticate that root. For dstack KMS specifically, even an authenticated KMS root does not by itself prove what code the serving KMS replica runs or which `compose_hash`es its authorization backend approves — see [Dstack KMS Key Custody](dstack_kms_key_custody.md#1-what-dstack-kms-enforces-locally-vs-what-it-delegates) and [Baseline 2](dstack_kms_key_custody.md#baseline-2-publish-dstack-kms-getmeta-evidence-and-pin-the-kms-root).
- **Verifier limit:** Different verifiers can validate the same custody chain against different roots, and a verifier that reads the root from untrusted evidence accepts any authority that signed the chain.

### Gap 6: No CPU-GPU binding, no model proof, no independent receipt time

**Spec basis:** `spec/aci.md` introduction, §8.3, §11, §12; §8.3 at `e0d1f5a8` for the accelerator claim.

- **What the spec defines:** `gpu_attested` proves a genuine GPU exists, not that it is bound to the serving CPU TEE (§8.3, §11). Canonical model identifiers are out of scope (introduction), `model_weights_provenance` has no defined evidence mechanism (§8.3), and `served_at` is self-asserted with no receipt ordering or transparency log (§11; §12 anticipates SCITT).
- **Accelerator claim at `e0d1f5a8`:** [`spec/aci.md` at `e0d1f5a8`](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/spec/aci.md#L920) replaces `gpu_attested` with `no_unattested_accelerators`: no GPU or NVSwitch attached to a TEE that sees the plaintext is outside a verified confidential-computing attestation. The claim is about coverage: it does not show which GPU served a request. §11 no longer has the `gpu_attested` statement. At that commit, the gateway's [claim mappers](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/src/aggregator/service/claims.rs#L20-L33) set the claim as follows:
  - **Phala direct** ([`phala_direct_accelerators_claim`](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/src/aggregator/service/claims.rs#L404-L439)) asserts it as `hardware_proven` only when the attested `vm_config` has `num_nvswitches` 0 and `hotplug_off` true, and either `num_gpus` is 0 or the boot-time GPU attestation has `cc_mode` `on`. In the boot-time attestation, dstack OS attests each attached GPU with `nvattest` before the workload starts and records the result in RTMR3 ([Phala direct verification](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/docs/providers/phala-direct/verification.md#L88-L100)). With NVSwitches, hotplug on, or Protected PCIe mode (`cc_mode` `ppcie`), the claim is `unknown`.
  - **Tinfoil** ([`tinfoil_accelerators_claim`](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/src/aggregator/service/claims.rs#L465-L488)) asserts it as `verifier_derived` when `tinfoilsh/confidential-model-router` signs the router release, and the measured router config has `router_gpus` 0 and `router_debug` `false`. For the model enclaves behind the router, the claim relies on the signed router code, which forwards only to enclaves that it verifies against pinned Tinfoil releases. Otherwise the claim is `unknown`.
  - **Chutes** ([`chutes_accelerators_claim`](https://github.com/Dstack-TEE/private-ai-gateway/blob/e0d1f5a8ea0be391684af4db78e7dc6bbf370c56/src/aggregator/service/claims.rs#L441-L463)) never asserts it. It refutes it as `verifier_derived` when the signed, NRAS-verified GPU reports show Protected PCIe mode (8×H200), and sends `unknown` otherwise.
  - **All other upstreams** send `unknown`: NEAR AI and 0G (`IntelTdxClaims`), SecretAI, ArmetAI, and the generic mapper, which serves every other provider type.

  Teep accepts only the name `no_unattested_accelerators` and rejects a session record that has `gpu_attested` in its place. No teep check reads the claim.
- **The gap (stated limits):** These are explicit specification limits rather than unstated omissions. See [gpu_cpu_binding.md](gpu_cpu_binding.md) and [model_weights.md](model_weights.md) for the underlying hardware and weight-authentication gaps.
- **Verifier limit:** GPU evidence does not identify the CPU TEE that the GPU is attached to. A boot-time attestation connects the GPUs to the CVM only through measured OS code inside the CVM, which attests the GPUs that it can reach: the binding is in measured software, not in hardware. `model_weights_provenance` carries only its stated `source`; receipts prove what the gateway signed, not when or whether others were omitted.

### Gap 7: Stream integrity before receipt verification

**Spec basis:** `spec/aci.md` §7, §7.1; `spec/e2ee-v2.md` §4, §7, §8.

- **What the spec defines:** Receipts hash exact wire bytes (`response.returned`, `e2ee-v2` §8) and are fetched from `GET /v1/aci/receipts/{id}` (§7.1). For streams, the gateway publishes the receipt before the terminal event once the upstream terminal is accepted or the adapter reaches clean EOF; cancellation or failure can leave a reserved ID unpublished, and *"a receipt records the gateway's observed exchange; it does not prove client delivery or model-generation completeness"* (§7.1). E2EE v2 encrypts each field with a fresh ephemeral key (`e2ee-v2` §4), so stream order and truncation rely on the post-stream receipt (`e2ee-v2` §7).
- **The gap.** Field AEAD tags in E2EE v2 protect ciphertext integrity under the ephemeral key. They do not identify the sender or authenticate stream continuity. The E2EE v2.1 `e2ee_mac` authenticates each object under the request key. It does not establish the sequence or completeness of the stream. A client can act on content before teep verifies the receipt. A later failure cannot recall that content.
- **Verifier limit.** After a client disconnects, teep can still [finish reading the response and check its receipt](../providers/phalacloud/phalacloud_support.md#receipts). A verified hash covers the complete wire response. It cannot establish which bytes the client received. If teep has only a prefix, the receipt for the complete response cannot authenticate that prefix on its own.

### Gap 8: Session records have no size bound

**Spec basis:** `spec/aci.md` §8.1, §9.2.

- **What the spec defines:** `GET /v1/aci/sessions/{session_id}` returns full evidence; the list endpoint returns abbreviated entries that retain `evidence.digest` and drop `evidence.data`, noting *"An abbreviated entry does not hash to its id — fetch the full record to verify (§9.2)"* (§8.1).
- **The gap:** The specification sets no bound on session record size or session count per model, defines no paging, and does not state that sessions sharing an `evidence.digest` share one evidence bundle.
- **Verifier limit:** A verifier that bounds its fetch verifies and pins only a subset of the model's sessions and cannot assume unverified sessions would pass.

---

## Remediation

The changes below are independent and complementary — grouped by whether they extend the ACI/1 specification or require deployment-level additions.

### Protocol Changes (ACI/1 Specification)

- **Gap 1 — Client-challenged upstream evidence:** Define an optional request field carrying a client nonce through the aggregator to the upstream and an `upstream.verified` form citing evidence bound to that nonce. As an incremental step, require `established_at` to record evidence collection time and require one session per authorizing verification round.
- **Gap 2 — Intermediaries, capability binding, and E2EE v2.1 enforcement:** Bind `service_capabilities` (including `serving` and `supported_e2ee_versions`) and `source_provenance` into the hardware-bound keyset (or require a post-SPKI-pin re-fetch of `/v1/aci/attestation`) so an intermediary cannot flip `serving` to `direct` or tamper with `supported_e2ee_versions` for clients that read that list instead of the hardware-bound keyset. Require E2EE v2.1 (retiring v2) and key or salt `request.received.body_hash`. Define an intermediary role that forwards reports unchanged, proxies session/receipt lookups (or binds receipts to a user-held token alongside the API key), and publishes a signed/attested model-routing map.
- **Gap 3 — Measured or content-addressed routing:** Require the upstream table, model-to-upstream mapping, and upstream verification policy to be measured in the workload or published as a content-addressed document cited by sessions/receipts. For stronger confidentiality, define an extension letting clients encrypt directly to an attested upstream E2EE key (moving E2EE termination past the aggregator).
- **Gap 4 — Cross-family ordering and deny-list format:** Add a monotonic provenance sequence across families (verifiers reject lower sequences after verifying a higher one), define a maximum `not_after` lifetime, and specify a standard deny-list format and discovery channel (or transparency-log binding).
- **Gap 5 — Standard custody profiles:** Define per-mechanism custody profiles specifying where the key-release authority publishes its root and how verifiers authenticate it (for dstack KMS, naming the on-chain contract, chain ID, and required KMS attestation state; see [dstack_kms_key_custody.md](dstack_kms_key_custody.md#baseline-2-publish-dstack-kms-getmeta-evidence-and-pin-the-kms-root)).
- **Gap 7 — Incremental stream authentication:** Define per-chunk signatures or a running hash verifiable during streaming, or require publishing a receipt over bytes sent on cancelled streams.
- **Gap 8 — Session bounds and bundle deduplication:** Set maximum session record size and session count per model (or add paging) and state normatively that sessions sharing an `evidence.digest` share their evidence bundle.

### Ecosystem and External Extensions

- **Gap 6 — External bindings:** Bind a GPU-to-CPU hardware-binding extension when standardized, define a canonical model identifier and weights-signing evidence format for `model_weights_provenance`, and make the SCITT transparency-log binding normative for receipts.

### Rollout Summary

| Gap | Change | Primary Owner | Protocol Wire Change? |
| --- | --- | --- | --- |
| Gap 8 | Session size/count bounds, paging, shared-bundle rule | Spec + Aggregator | Minimal (list paging / normative note) |
| Gap 3 | Measured or content-addressed routing configuration | Spec + Aggregator | Small (digest field in session/receipt) |
| Gap 4 | Cross-family provenance order, `not_after` cap, deny-list | Spec + Deployment | Small (provenance sequence + deny-list) |
| Gap 5 | Standard custody profiles (e.g., dstack KMS root + quote) | Spec + Deployment | Small (custody profile metadata) |
| Gap 2 | Require E2EE v2.1 + capability binding + intermediary role | Spec + Reseller | Yes (keyset/capability binding + receipt auth) |
| Gap 1 | Client-challenged upstream evidence / per-round sessions | Spec + Aggregator + Upstream | Yes (request/report path) |
| Gap 7 | Per-chunk stream auth or partial-stream receipts | Spec + Aggregator | Yes (stream/receipt format) |
| Gap 6 | GPU-CPU binding, model signing, SCITT receipts | External standards + Spec | Yes (new evidence/log bindings) |

---

## References

- **Specification:** [ACI/1, `spec/aci.md` at `55d2bb35`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/aci.md) and [E2EE v2 / v2.1, `spec/e2ee-v2.md` at `55d2bb35`](https://github.com/Dstack-TEE/private-ai-gateway/blob/55d2bb358e7a16b5298eb14b461036a1dc79624d/spec/e2ee-v2.md) (E2EE v2.1 added in [`dd75d13c`](https://github.com/Dstack-TEE/private-ai-gateway/commit/dd75d13cb8987c17f624833da7cb4979bcb1d21f); earlier reads at [`dd333b24`](https://github.com/Dstack-TEE/private-ai-gateway/blob/dd333b24324a96468bc19137fbcf6c45aeecc366/spec/aci.md) and [`8d0018f8`](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md))
- **Deployment evidence:** Measured gateway compose in [the Venice ACI/1 capture of 2026-08-26](https://github.com/13rac1/teep/blob/2741df3874483ce1e9c0152f662c5e17cfdd2ea4/internal/integration/testdata/venice_aci_e2ee-gpt-oss-120b-p_20260826_010734/responses/0001_api.venice.ai_api_v1_tee_attestation.body) (`evidence.app_compose`), and the checked-in `tee.redpill.ai` capture of 2026-10-29 ([`422be60c`](https://github.com/13rac1/teep/commit/422be60c), `app_compose` sha256 `aa767dbc886174737fcc77083851e3dbdea093b976404755a3f5a68c0d9e7992`)
- **Standards named by the specification:** [RFC 8785 (JCS)](https://www.rfc-editor.org/rfc/rfc8785), [RFC 9334 (RATS)](https://www.rfc-editor.org/rfc/rfc9334), [RFC 9458 (Oblivious HTTP)](https://www.rfc-editor.org/rfc/rfc9458), [RFC 9943 (SCITT architecture)](https://www.rfc-editor.org/rfc/rfc9943)
- **Deployment-level analysis:** [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](aci_gateway.md)
- **Related gaps:** [Dstack KMS Key Custody: Unverified Key-Release Authority and Shared Secrets](dstack_kms_key_custody.md), [Dstack Integrity Chain: In-Band Discovery Gap](dstack_integrity.md), [NEAR Cloud Gateway Integrity: Direct Retirement, Gateway Plaintext, and Partial Backend Admission](near_gateway_integrity.md), [Hardware Attestation Binding Issues and Mitigations](gpu_cpu_binding.md), [Model Weight Authentication](model_weights.md)

---

## Teep Status

`teep` verifies ACI/1 responses from Phala Cloud (canonical `/v1/aci/attestation` bound to the §3.2 statement), Venice, and NanoGPT (compatibility route binding only the signing key and client nonce) in `internal/provider/aci`.

| Gap | Current `teep` Enforcement | Limitation / Next Step |
| --- | --- | --- |
| Gap 1 | **Phala Cloud:** audits a bounded session set (`aci_session_verified`, enforced), pins verified sessions (`aci_session_ids`), and checks receipt session/time bounds. **Venice / NanoGPT:** no session fetching; `nvidia_signature` and `nvidia_nonce_client_bound` allowed to fail for Venice ACI/1 (skipped if absent, failed if invalid). | Protocol defines no client-challenged upstream evidence; session fetching on compatibility routes is not yet implemented. |
| Gap 2 | **NanoGPT:** sends requests without E2EE by default (the 2026-11-13 NanoGPT manifest records `e2ee.error`: `"expected encrypted string"`). | Cannot fetch NanoGPT receipts (§7.6 ties receipts to NanoGPT's API key); E2EE v2 also allows key substitution ([aci_gateway.md](aci_gateway.md#relay-and-compatibility-route-gaps)). |
| Gap 3 | **Phala Cloud:** session pinning restricts routing to verified upstreams. **Venice / NanoGPT:** reports measured gateway compose (`gateway_compose_binding`). | No session pinning on compatibility routes; protocol defines no upstream E2EE key. |
| Gap 4 | Teep checks keyset expiry, gateway identity and quote-to-compose binding. The [repository check](../../internal/attestation/report.go) evaluates gateway names even when model repositories are absent. Missing model evidence still fails the aggregate check. | The seven [listed gateway repositories](../../internal/provider/aci/policy.go) require compose binding alone. Teep skips Sigstore lookups for those entries. Compose binding authenticates the image references but cannot prove who published the images. Teep does not verify `source_provenance`. The protocol supplies no rollback order or deny-list channel. See [gateway enforcement and keyset limits](aci_gateway.md#teep-status) and [KMS custody](dstack_kms_key_custody.md#gap-2-unverified-authorization-policy-and-unauthorized-container-releases). |
| Gap 5 | Checks `aci.GatewayPins` (compiled-in pairs of KMS root and gateway app ID; 2026-11-12 pair and dstack-0.6.7 pairs manually checked against Phala's on-chain contracts, 2026-08-25 pair not checked against the contract and still accepted). | Runtime on-chain contract and KMS CVM quote verification not yet implemented ([aci_gateway.md](aci_gateway.md#verifier-policy-and-enforcement-gaps)). |
| Gap 6 | `cpu_gpu_chain` and `measured_model_weights` fail and are in default `allow_fail`; Phala Cloud receipts are verified but not persisted. | No protocol evidence exists for CPU-GPU binding or model weights; enforcing would block all ACI/1 requests. |
| Gap 7 | Phala Cloud requires a verified receipt for success. Teep holds buffered output until verification. The [relay](../../internal/proxy/authorized_inference.go) can reject invalid headers or fail before stream output without fetching a receipt. After stream output, teep [checks the receipt](../../internal/proxy/receipt.go) even on delivery failure when it can finish the exchange. | A gateway failure can end the [authorization generation](../transport/retries.md) after the client has received content. Holding all output until verification would disable streaming. |
| Gap 8 | Fetches up to 4 Phala model CVM bundles first, then Chutes bundles within an 8 MiB Chutes cap; reconstructs sessions sharing an `evidence.digest` from one full record and pins only verified sessions. | Protocol sets no size or count bound on session records, so unbounded full fetches carry no upper cost limit. |

`teep`'s report records every allowed failure on each request (a few allowed factors are skipped when evidence is absent, such as NVIDIA checks without a GPU payload). As deployments add evidence for these gaps, `teep` can verify them and move the corresponding factors out of default `allow_fail`.
