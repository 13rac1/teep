# ACI/1 Gateway: Attested Gateway, Unattested Inference Host

Venice, Phala Cloud and NanoGPT send some of their TEE models through one
shared, hardware-attested gateway that forwards each prompt to a separate
inference service. The gateway's hardware and keys are attested, but teep
does not check which code the gateway runs. The machine that runs the
model is not attested to the client, so whoever operates that machine
can read prompts and responses. This document records the evidence, what
teep verifies and allows, and what remains for each provider. The limits
of the ACI/1 protocol itself, which apply to every deployment, are in
[ACI/1 Specification: Assurance Limits and Deployment Requirements](aci_specification.md);
this document covers what these deployments add or lack.

## The Problem

A user who sends a prompt to one of these models gets a hardware-backed
guarantee about the gateway that forwards the prompt, not about the machine
that processes it. The gateway receives the user's traffic and forwards it
over its own connection to an inference service. The GPUs that answer
can prove their identity fresh for each request, but nothing given to the
client proves which host they are in or what software drives them. For some
models the provider sends no GPU evidence at all (residual exposure 11).

The three providers reach the gateway in different ways. Phala Cloud's
clients connect to the gateway directly. Venice's and NanoGPT's clients
connect to the provider, which then calls the gateway. For Venice, teep
encrypts the message content of each request to a key that only the
gateway holds, so the provider's servers relay that content as ciphertext.
For NanoGPT, E2EE is off by default, so NanoGPT's servers read the request.

## Impact

The operator of the inference host, and anyone who compromises that host,
can read every prompt and every response in plaintext. The gateway
decrypts the traffic by design: the gateway's evidence names no attested
backend, and the relayed GPU evidence proves only that real GPUs answered,
not which host holds them. On the gateway's TEE-only hostnames, the
measured gateway code verifies that each upstream runs in a TEE before it
forwards a prompt, but the client receives none of that upstream evidence.

What the user keeps bounds the exposure. The gateway is a genuine TDX CVM
whose quote measures its compose manifest; teep checks that binding but not
the manifest's images, commit or source provenance (residual exposure 6),
so the operator of the gateway app can deploy other code. Its keys
are issued by a pinned key-release authority to the pinned gateway
application, and its quote binds its signing key and the client's fresh
challenge. A network attacker, an attacker who holds only a WebPKI
certificate, and an unrelated tenant of the same key-release authority
cannot present the gateway's evidence.

For each provider, the remaining exposure is:

- **Venice:** the inference host operator, and Venice as the party that
  composes the attestation response. Venice's servers relay the encrypted
  message content and cannot read it, but they read every other request
  field, and they can read and forge each response by replacing teep's
  public key (residual exposure 10).
- **Phala Cloud:** the upstreams that teep verified and pinned: Phala's
  model CVM and Chutes instances, whose attested sessions teep audits
  (residual exposure 1). The client's TLS connection ends inside the gateway
  CVM at the TLS key that the attested keyset lists for the host, and the
  content is encrypted to the gateway.
- **NanoGPT:** the inference host operator, and NanoGPT. E2EE is off by
  default, so NanoGPT's servers read the whole request and response
  (residual exposure 9).

A provider can also choose the response format for each request, so a
model that today attests its own inference host can be answered with a
genuine gateway attestation (residual exposure 3).

---

## Technical Background

**The ACI/1 response.** An ACI/1 attestation carries `attestation.evidence`
(the TDX quote, the RTMR event log, the `app_compose` manifest, the
`key_custody` signatures, and a `downstream_tls_binding`), a
`workload_keyset` with its `workload_keyset_digest`, a `source_provenance`
block naming the source repository, and a `service_capabilities` block
whose `serving` field distinguishes an aggregator from a model endpoint.
Since [`673efd09`](https://github.com/Dstack-TEE/private-ai-gateway/commit/673efd09)
the block can also list `supported_multipart_constraint_endpoints`, the
paths that accept §5.3 serving constraints of a multipart request in the
`X-ACI-Provider` header (§4.1). The hardware quote does not commit this
list. Teep checks only its shape: at most 16 distinct clean URL paths.
Teep sends Phala Cloud only chat and embeddings requests, and pins attested
sessions only in their JSON body, so it does not use the list.
A member that teep does not define is reported in the allowed
`response_schema` factor and read by no check. Inside `workload_keyset`
such a member stays in the keyset digest, which teep computes over the
keyset as served. A member whose name differs from a defined member only
in letter case is refused: encoding/json would let it set the defined
field, so the document is ambiguous, not extended. The Chutes evidence
inside a Phala Cloud session does not have this check yet. There, a
different reading of `e2e_pubkey` fails, because the key must hash to the
channel binding that REPORTDATA binds.

**Three response variants.** Venice relays the attestation with its own echo
fields (`nonce`, `model`, `upstream_model`, `verified` and others). NanoGPT
returns the gateway's own form: no echo fields, and an `all_attestations`
list with one copy of the attestation. teep accepts that list only when it
holds exactly one entry equal to the top-level fields. Phala Cloud returns
the canonical report of `/v1/aci/attestation`: `api_version`, `attestation`,
`service_capabilities` and `workload_keyset_digest`, with no echo fields and
no GPU evidence.

**Host-selected TLS binding.** The gateway terminates TLS for each of its
public hostnames inside the gateway CVM. Its keyset lists one TLS key for
each hostname (`tee.redpill.ai`, `inference.phala.com`, `api.redpill.ai`),
and `downstream_tls_binding` names the entry for the hostname that the
attestation request used: the key "clients of this deployment pin" (ACI/1
§4.2). The binding therefore shows which gateway hostname the gateway's
client used. It does not describe a hop from the gateway to the inference
host.

**TEE-only hostnames.** The measured gateway configuration lists
`tee.redpill.ai` and `inference.phala.com` as `tee_only_domains`. On those
hostnames the gateway sends a prompt only to an upstream it verified as a
TEE, and refuses the prompt otherwise (ACI/1 §1.2). `api.redpill.ai` is not
TEE-only; the gateway may route its requests to an upstream without a TEE,
unless the request carries `aci_verified` (ACI/1 §5.3).

**dstack identity.** A dstack application has an `app_id`. The gateway's
app id is recorded in the RTMR3 "app-id" runtime event, which makes it a
value the event-log replay authenticates against the quote: for a dstack
runtime event the replay recomputes the digest from `(event_type, event,
event_payload)` rather than trusting the declared digest, so the app id
cannot be free text that survives a passing replay. `MRConfigID` holds
`sha256(app_compose)`, which binds the compose manifest, and therefore the
pinned image digests, to the quote.

**dstack-KMS key custody.** Each workload key carries a two-signature
chain. The app key signs `{purpose}:{compressed kms_public_key}`, and the
KMS root signs `dstack-kms-issued:` || `app_id` || compressed app key. Both
are 65-byte recoverable secp256k1 signatures over keccak256 of the message.
Recovering the root from the second signature and requiring it to be an
accepted dstack-KMS root, together with requiring the recovered `app_id` to
be the authenticated gateway app id, ties a key to this gateway rather than
to any application the same KMS serves. dstack governs key release through
an on-chain `KmsAuth` contract that holds the KMS root identity and the
per-app authorization.

**Two REPORTDATA schemes.** The gateway serves two report routes. The
ACI/1 route `/v1/aci/attestation` binds sha256 of the §3.2 statement over
the `workload_keyset_digest` and the client nonce, so every keyset field is
hardware-anchored; it carries no GPU evidence. The compatibility route
`/v1/attestation/report` uses the dstack layout, which binds the
keccak256-derived address of the signing key and the client nonce, and
relays the upstream GPU evidence; the other keyset fields are self-asserted
(residual exposure 7). Phala Cloud verifies the ACI/1 route. Venice and
NanoGPT relay the compatibility route.

---

## Verification Surface

### Enforced and verified

- The gateway TDX quote: structure, Intel cert chain, signature, debug bit,
  event log replay against all four RTMRs. Proof of Cloud registration
  (`gateway_cpu_id_registry`) is checked and allowed to fail; see below.
- For Phala Cloud, `aci_session_verified` and `aci_receipt_verified` are
  enforced. teep sends a request only through attested sessions that passed
  its audit, and `teep serve` checks the receipt of every successful
  response. A stream reaches the client before that check (residual
  exposure 12).
- `gateway_tee_reportdata_binding`: for Venice and NanoGPT the quote's
  REPORTDATA binds the gateway's signing key (keccak256 address scheme) and
  the client nonce; for Phala Cloud it is sha256 of the §3.2 statement over
  the recomputed keyset digest and the client nonce. E2EE authorization reads
  this factor for ACI/1; the core `tee_reportdata_binding` never passes.
- `aci_key_custody`: the workload keyset digest recomputes (SHA-256 over
  the JCS-canonicalized keyset), the signing key is a member of that
  keyset, the dstack-KMS custody chain verifies (the app key signs the
  key's derivation purpose, the KMS root signs the app key together with
  the gateway app id, and the recovered root must be an accepted dstack-KMS
  root), the app id is on the accepted list, a non-null keyset subject
  must restate that app id, and the keyset must not have expired. One pin
  set (`aci.GatewayPins`) serves the three providers. The app id is read
  from the RTMR3 "app-id" runtime event, so `gateway_event_log_integrity`
  authenticates it against the quote.

  The quote hardware-binds only the signing key and the client nonce. The
  rest of the keyset (`not_after`, `subject`, `tls_public_keys`) is
  self-asserted: the keyset digest is recomputed only against the same
  response, not against the quote. A keyset whose `not_after` is more than
  365 days after the verification time fails the check (ACI/1 §3.1). See
  residual exposure 7.
- `nonce_match` and `gateway_nonce_match`: a Venice-variant response must
  echo the client nonce exactly; one without the echo fails, and both
  factors stay enforced for Venice. The gateway variant (NanoGPT) and the
  canonical report (Phala Cloud) echo no nonce: both factors fail and are
  allowed; freshness rests on `gateway_tee_reportdata_binding`, and for
  NanoGPT the GPU evidence nonce on `nvidia_nonce_client_bound`.
- `gateway_compose_binding`: the gateway publishes its `app_compose` and
  `sha256(app_compose)` matches the quote's MRConfigID. The manifest pins
  each image by sha256 digest. The policy (`aci.GatewayImages`) lists the
  images of the compose deployed on 2026-10-27 and 2026-10-29:
  `ghcr.io/dstack-tee/dstack-ingress`,
  `ghcr.io/redpill-ai/private-ai-launcher`,
  `ghcr.io/dstack-tee/dstack-verifier`,
  `ghcr.io/edgelesssys/privatemode/privatemode-proxy` and
  `prom/node-exporter`; the policy lists them but teep does not compare them. The Privatemode proxy is
  Edgeless Systems' client for an upstream; teep checks neither its digest
  nor an attestation of its own. teep's gateway image list is never
  compared today: `component_recognition` fails first because an ACI/1
  report has no model compose, and that factor is allowed to fail
  (residual exposure 6).
- The relayed NVIDIA evidence of NanoGPT: per-GPU cert chains and SPDM
  signatures verify, and the EAT nonce matches the client nonce. On
  2026-11-14, 2 of 7 NanoGPT ACI/1 models (TEE/gemma-4-31b-it,
  TEE/gpt-oss-120b) carried an empty EAT `evidence_list`; their enforced
  `nvidia_signature` and `nvidia_nonce_client_bound` failed, and teep blocked
  them. Venice evidence gets the same checks, but these two factors are
  allowed to fail for Venice (residual exposure 11). The Phala Cloud report
  carries no GPU evidence; its GPU factors are allowed to fail
  (`PhalaCloudACIDefaultAllowFail`).
- For Phala Cloud, `tls_key_binding`: the certificate key of
  `tee.redpill.ai` on the connection that carries the report must equal the
  keyset entry for that host, and `downstream_tls_binding` must name the
  same entry. Inference requests use connections pinned to that key; a
  connection of another key sends no request bytes.
- For Phala Cloud, every successful inference response must carry
  `X-ACI-Keyset-Digest`. A response without it, or with another keyset
  digest, fails before teep relays it. The authorization ends, so the next
  request verifies the served keyset again (§3.1).
- Venice and NanoGPT: teep does not check `X-ACI-Keyset-Digest`. On the
  compatibility route the gateway quote binds the signing key, not the
  keyset digest (residual exposure 7), so the report has no hardware-bound
  digest to compare with; the report carries no digest
  (`ACIKeysetDigest`) and `CheckServedKeysetDigest` accepts the response.
  Venice does not relay the header; for NanoGPT it is not observed.

### Failed and allowed (`ACIDefaultAllowFail`)

The factors that describe the inference host are allowed to fail. On
2026-11-14 the eleven `tee_*` factors, `intel_pcs_collateral`,
`measured_model_weights`, `event_log_integrity` and `cpu_id_registry` failed
or were skipped. Of the model-tier supply-chain factors, `compose_binding`
and `component_recognition` failed; the others passed or did not apply.
`gateway_cpu_id_registry` is in the list too: a Proof of Cloud outage must
not block the gateway. On 2026-11-14 a Proof of Cloud peer served an expired
certificate, so the factor was skipped on every ACI/1 report. `cpu_gpu_chain`
fails because the GPUs cannot be bound to any attested CPU: the only
attested CPU is the gateway's, and the GPUs are not in it.
`aci_backend_named` fails because no attested evidence binds a backend for
the requested model: the gateway variant names no model, and the Venice
variant names one only as the provider's assertion, which the detail
repeats. `gateway_tee_measurement` is in the list too: teep checks the
gateway MRTD/MRSEAM against the dstack gateway allowlist
(`aci.GatewayMeasurementPolicy`, shared by the three providers), and a
gateway MRTD that is not in it fails the factor without blocking.
`nvidia_signature` and `nvidia_nonce_client_bound` are in the Venice list
(`VeniceACIDefaultAllowFail`), not in the shared ACI/1 list, because some
Venice responses carry no GPU evidence (residual exposure 11). Each of these
stays visible in the report with its status. Removing the entry of a factor
that fails or is skipped on every ACI/1 report, such as `tee_quote_present`
or `compose_binding`, blocks every ACI/1 model of the three providers.

---

## Detailed Gap Analysis

### Evidence: one shared gateway

- **Venice, 2026-08-25:** two models with different upstream vendors
  (`e2ee-glm-5-2-p` → z-ai/glm-5.2, `e2ee-gpt-oss-120b-p` →
  openai/gpt-oss-120b) present the same `workload_keyset_digest`, signing
  key, TLS keys for three gateway hostnames, compose manifest and TDX
  measurements; only the relayed GPU evidence differs.
  `TestVeniceACI_GatewayIdentityAcrossModels`
  ([Venice ACI/1 replay tests](../../internal/integration/venice_aci_test.go))
  asserts this for the checked-in captures.
- **Phala Cloud and NanoGPT, 2026-10-29:** the captures from
  `tee.redpill.ai` (`qwen/qwen3.8-27b`) and `nano-gpt.com`
  (`TEE/gemma-4-26b-a4b-uncensored`) carry the same keyset digest and the
  same `app_compose` (sha256 `aa767dbc…`).
  `TestVerifyRun_ConcurrentACIProviders`
  ([gateway ACI/1 replay tests](../../internal/integration/gateway_aci_test.go))
  verifies the three providers' captures against the one pin set.
- In every capture the attested VM reports `num_gpus: 0` while the response
  carries GPU attestation entries (relayed evidence),
  `service_capabilities.serving` is `"aggregator"`, and
  `source_provenance.repo_url` names `Dstack-TEE/private-ai-gateway`.

### Evidence: which gateway hostname each provider uses

The `downstream_tls_binding` of each capture names the gateway hostname
that the attestation request reached:

| Provider | teep connects to | Binding in the response | TEE-only hostname |
| --- | --- | --- | --- |
| Venice (2026-08-26) | `api.venice.ai` | `api.redpill.ai` | No |
| Phala Cloud (2026-10-29) | `tee.redpill.ai` | `tee.redpill.ai` | Yes |
| NanoGPT (2026-10-29) | `nano-gpt.com` | `api.redpill.ai` | No |

On 2026-10-29, requests from teep directly to each of the three gateway
hostnames received the binding for the hostname requested, and
`tee.redpill.ai` and `inference.phala.com` listed the same 22 models, a
subset of the 65 models of `api.redpill.ai`.

Venice and NanoGPT therefore fetched the attestation report through
`api.redpill.ai`, which is not TEE-only. The table shows only the hostname
used for the attestation request: teep cannot see which hostname a provider
uses for inference requests, or whether those requests carry
`aci_verified`. The Venice observation is from 2026-08-26 and can be out of
date.

### Residual exposure

1. **The inference host is unattested to the client.** The operator of the
   inference host can read prompts and responses in plaintext. This is the
   gap that the allowed core factors state on every report. On a TEE-only
   hostname the measured gateway code verifies the upstream before it
   forwards; on `api.redpill.ai` it may forward to an upstream with no TEE.
   For Venice and NanoGPT, teep receives no upstream evidence. For Phala
   Cloud, teep audits a bounded set of the attested sessions of the model
   and pins the sessions that pass on every request, so the gateway serves
   the request only through a verified upstream. What remains: the client
   nonce does not reach the upstream (a session is a snapshot of the
   gateway's verification, with the gateway's nonce); for the Phala model
   CVM teep checks RTMR1 and RTMR2 only for the dstack 0.6 release images,
   and has no policy for RTMR0, RTMR3, the RTMRs of dstack 0.5 images,
   compose content and container images; it allows RTMR0 of a Chutes
   instance to fail; it sends no Sigstore, Proof of
   Cloud or NRAS request for a session; and the bounded set narrows routing
   to the pinned upstreams. On 2026-11-03, for `qwen/qwen-2.5-7b-instruct`
   (one of four models that list only Phala), the gateway replaced the
   session at each re-verification and refused the pin with HTTP 412; on
   2026-11-14 that model passed `aci_session_verified` and
   `aci_receipt_verified`. On 2026-11-14, 9 of 23 Phala Cloud models failed
   the enforced `aci_session_verified` and were blocked. For 4, the sessions
   came from `private-ai-verifier/near-ai-gateway/v1`, and for 2 from
   `private-ai-verifier/tinfoil/v1`; teep does not verify the evidence of
   either verifier. 1 had an MRTD that is not allowed. 2 had a
   `proxy_image_sha256` channel binding, which is not a channel binding of
   ACI/1. See the
   [Phala Cloud provider document](../providers/phalacloud/phalacloud_support.md#attested-sessions).
2. **The KMS root and gateway app id are trust on first use.** The accepted
   dstack-KMS root and gateway app id in `internal/provider/aci/keyset.go`
   were recovered from live attestations. Whoever controls those lists
   controls which key-releasing authority and which dstack app teep accepts
   as the gateway for the three providers. Corroborate the KMS root against
   the dstack KmsAuth registry (Phala publishes it on-chain) before
   extending it. The pair of the 2026-11-12 deployment (app id
   `89c51ab8…`, root `02a335ae…`) was read once from Phala's Base KMS
   contract at block 56,649,485: the contract registers the app id and
   pairs the root with the KMS CA key that the gateway quote measures. The
   pair of 2026-08-25 is not registered there, and teep still accepts it.
   The roots and the app ids are two separate lists, so teep accepts any
   listed root with any listed app id. teep does not read the contract
   itself; the lists are still a pin.
3. **A provider can downgrade a dstack model to ACI/1 reporting.** teep has
   no authenticated binding from a model name to its expected attestation
   format, so the provider chooses the format per response and thereby
   selects the enforcement list (`config.MergedAllowFail` keys on the
   parsed format). A model that today attests its own inference host
   through the dstack format (Venice and NanoGPT serve such models) could
   instead be answered with a genuine gateway attestation, and teep would
   report it gateway-only. A third party cannot do this: passing the ACI/1
   list requires the real gateway's quote with the client nonce. Closing it
   needs a per-model expected-format pin.
4. **Gateway measurements change with each image update.** On 2026-11-14 the
   gateway's `vm_config`, which teep does not verify, named the image
   `dstack-0.5.12`, and the gateway quotes have the MRTD reproduced from the
   non-dev `dstack-0.5.12` release (`DstackGatewayMeasurementPolicy()`).
   RTMR0-2 change when the gateway image or its VM configuration changes,
   and that policy has no RTMR0-2 values, so `gateway_tee_hardware_config`
   and `gateway_tee_boot_config` are allowed to fail. MRTD and MRSEAM come
   from the compiled gateway allowlist, which changes only with a teep
   release; `gateway_tee_measurement` is allowed to fail until teep verifies
   an allowlist update without a release. See [measurement
   allowlists](../measurement_allowlists.md).
5. **The downstream TLS binding is reported, not compared.** teep reports
   the binding as `gateway_downstream_tls` metadata. For Venice and NanoGPT
   it names `api.redpill.ai`, a hostname teep does not connect to. The field
   sits under `attestation.evidence` and is covered by neither the keyset
   digest nor the custody chain, so it is a self-asserted claim.
6. **teep does not check which code the gateway runs.** `gateway_compose_binding`
   checks only that the quote measures the compose the response carries.
   teep checks no compose hash, image, digest, launcher commit
   (`PRIVATE_AI_GATEWAY_REPO_COMMIT`) or `source_provenance`, although ACI/1
   §9.1 step 4 says a verifier must reject a report without acceptable
   provenance. The gateway image list in the policy is never compared:
   `component_recognition` fails first because an ACI/1 report has no
   model compose, and it is allowed to fail. The gateway MRTD, MRSEAM and
   RTMR factors are allowed to fail too (residual exposure 4). The operator
   of the gateway app can therefore have the KMS release its keys to other
   code, and every enforced factor still passes.
7. **Keyset metadata is not hardware-anchored for Venice and NanoGPT.** On
   the compatibility route the gateway REPORTDATA binds only the signing key
   and the client nonce, so `not_after`,
   `subject` and `tls_public_keys` are self-asserted. A party that can
   rewrite the response and re-serve teep's request to the genuine gateway
   (the provider that relays the response, or a TLS-position attacker who
   has defeated WebPKI and Certificate Transparency) can change `not_after`
   and recompute the digest without detection. This does not affect the
   confidentiality of Venice's E2EE: the E2EE key stays bound by
   REPORTDATA and by the custody chain, and per-request freshness is the
   REPORTDATA nonce. The `not_after` check is a rotation bound that holds
   against an honest gateway. Phala Cloud verifies the ACI/1 route, whose
   REPORTDATA binds the whole keyset; for Venice and NanoGPT, closing it
   requires the provider to relay that route. `teep serve` sends no request
   under a keyset from its `not_after` on: the cached authorization of
   Phala Cloud, and the cached report of Venice and NanoGPT, end at it, and
   the next request verifies again. A keyset without a valid `not_after`
   counts as expired.
8. **The TLS key binds only the hosts that teep connects to.** For Phala
   Cloud, teep compares the certificate key of `tee.redpill.ai` with the
   hardware-bound keyset entry for that host and pins inference connections
   to it, so a party that holds another certificate for the host cannot
   take the place of the gateway. Venice and NanoGPT connect to their own
   servers, whose TLS keys no attestation lists (residual exposure 9 for
   NanoGPT).
9. **NanoGPT is an unattested hop.** NanoGPT's servers receive the request
   over TLS to `nano-gpt.com`, which no attestation covers, and forward it
   to the gateway. E2EE is off by default for NanoGPT, so they read the
   whole request. With `e2ee = true` they would relay the message content
   as ciphertext, but they see the other request fields and choose the
   gateway hostname, they can read the generated content by replacing
   teep's public key in the request, and they can forge, drop, reorder or
   repeat response content (residual exposure 10).
   In the 2026-10-29 capture, NanoGPT fetched the attestation report
   through `api.redpill.ai`, which is not TEE-only; the hostname of its
   inference requests is not observed. NanoGPT does not forward E2EE v2:
   a live E2EE v2 request on 2026-10-30 (`TEE/gemma-4-26b-a4b-uncensored`) received an SSE stream whose second chunk carried `choices.0.delta.content` in plaintext. teep refused the response (`e2ee_usable` failed: "expected encrypted string but not recognised"). The request content left teep as ciphertext. The gateway did not encrypt the response: this is consistent with NanoGPT not forwarding the E2EE v2 headers, or not forwarding the request to the gateway; a changed model would have made the gateway refuse the request instead. Until NanoGPT forwards E2EE v2, a NanoGPT ACI/1 model does not serve while E2EE is enabled.
10. **E2EE v2 responses are not authenticated.** E2EE v2 makes the content confidential against a relay, not authenticated against it. The gateway encrypts each response field to teep's public key with a fresh ephemeral key, and the associated data is public, so a relay (NanoGPT, or a party on the TLS path) can encrypt fields of its own, drop, reorder or repeat chunks, append `[DONE]`, and set the role, `finish_reason`, usage, id and other clear fields; teep then decrypts the forged fields and reports `e2ee_usable` passed. The specification authenticates the response through the signed ACI receipt (e2ee-v2 §3.2 and §7, ACI/1 §7). For Phala Cloud, `teep serve` verifies the receipt of every successful response and `teep verify` the receipt of its probe ([Receipts](../providers/phalacloud/phalacloud_support.md#receipts)); a stream reaches the client before the check. teep pins the response id of a stream and requires `[DONE]`; these checks detect only an honest error, not a relay. The associated data also does not bind `X-Client-Pub-Key` (e2ee-v2 §6), so a relay that replaces teep's public key with its own receives each response field encrypted to its own key and can read it ([ACI/1 specification, Gap 2](aci_specification.md)). NanoGPT's servers are such a relay; only the receipt shows the change. Venice's E2EE is not E2EE v2. Its response encryption has no associated data (`internal/e2ee/venice.go`). Venice's servers can replace teep's key in `X-Venice-Tee-Client-Pub-Key`, read each response field, and encrypt it again to teep's key. teep fetches no receipt for Venice.
    Under ACI/1 §7.6 a receipt is fetched with the API key that made the
    request. For Phala Cloud, teep holds that key and can fetch the
    receipt; for NanoGPT, NanoGPT made the gateway request with its own key,
    so teep cannot fetch it.
11. **Some Venice responses carry no GPU evidence.** The attackers are the
    operator of the downstream inference host and Venice, which builds the
    response. Some Venice responses leave out the GPU evidence (2 of the 6
    Venice ACI/1 models that answered on 2026-11-14: `e2ee-glm-5-2-p` and
    `e2ee-gpt-oss-120b-p`), so a prompt to those models can be served on any
    machine, with or without
    confidential GPUs, and nothing in the evidence shows it. The user keeps
    the guarantee about the gateway and the key that teep encrypts to, and
    loses the proof that real GPUs answered the request. Nothing stops it
    today: teep reports the missing evidence on those Venice ACI/1 reports
    and does not block. On 2026-11-14 those two responses set
    `gpu_evidence_omitted` to `true` and had no `nvidia_payload`. teep skips
    `nvidia_signature` and `nvidia_nonce_client_bound` for those responses.
    Both are in `VeniceACIDefaultAllowFail`, so a missing or invalid GPU
    signature blocks no Venice ACI/1 model. Enforcing them again needs a
    change of that list. Phala Cloud and NanoGPT are not
    affected by this allowance.
12. **The content of a streamed response reaches the client before its receipt.**

    - **Who:** a party that controls the attested gateway or its keys.
    - **What they do:** change a streamed response in flight, or send a
      forged one and stall before its end.
    - **What they get:** the content reaches the client before its receipt
      can be fetched.
    - **What stops it today:** nothing before delivery. teep reads the
      stream to its end, checks the receipt, and ends the
      [authorization generation](../transport/README.md) that the request
      used on a failure that the gateway causes, so the attacker gets one such stream per verification.

    The receipt is one signed record over the whole exchange: its
    `response.returned` event hashes the exact wire bytes of the response
    ([E2EE v2 §8](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/e2ee-v2.md#8-aci-receipt-integration)).
    A separate endpoint, `GET /v1/aci/receipts/{id}`, publishes it, and
    for a stream the gateway publishes it when the stream reaches its
    terminal ([ACI/1 §7.1](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md#71-lookup)). The
    specification calls the receipt "a signed, per-request event log"
    ([§7](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md#7-inference-receipts)), tells the client
    to check it "before relying on a response" and calls a kept receipt
    "your record of the exchange"
    ([§9.3](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md#93-verify-the-response)). It states
    that a receipt "does not prove client delivery or model-generation
    completeness", and that cancellation "can leave a reserved id
    unpublished" (§7.1). E2EE v2 authenticates each encrypted field with its
    AEAD tag, but anyone can encrypt a field to the client's public key; it
    checks stream order and truncation only "against the signed ACI receipt
    over the complete wire bytes"
    ([E2EE v2 §7](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/e2ee-v2.md#7-key-selection-validation-and-replay-protection)).
    Neither document defines an authentication per chunk.

    Observed on 2026-11-13 on Phala Cloud, model `qwen/qwen3.8-27b`: a
    client that cut a stream after 4 seconds and 57,981 body bytes got HTTP
    404 for the receipt until the receipt was served 25 seconds after the
    cut, about when the full answer would have ended. A complete run of the
    same prompt took 27 seconds, with 1,637 data lines, no comment lines,
    and at most 0.22 seconds between lines. The `body_hash` of the receipt's
    `response.returned` event matched no prefix of the bytes received,
    compared at every read boundary. This is one observation; the hash of
    the full answer was not confirmed.

    A client that leaves a stream early therefore cannot check what it
    received. What would close it, as gateway changes: a signature or a
    running hash for each chunk, or a receipt for a cancelled stream over
    the bytes that the gateway sent.

13. **The gateway's TCB level and PCK revocation are fetched but not evaluated.**
    teep fetches the Intel PCS collateral of the gateway quote, but no factor
    reads the TCB status or the result of the fetch.
    `gateway_tee_tcb_current` and `gateway_tee_tcb_not_revoked` do not apply
    to a TDX gateway. `intel_pcs_collateral` reads only the quote of the
    model's own CVM, and an ACI/1 report has none. A gateway on a revoked or out-of-date platform passes
    every enforced gateway factor; it still needs keys from an accepted KMS.

---

## Remediation

### Implementation Options

**Provider-side: give the client the upstream evidence.** The only option
that narrows residual exposure 1. The gateway records an attested session
for each verified upstream and can serve it (ACI/1 §8); teep verifies the
sessions before it sends and pins them with `aci_session_ids` (ACI/1 §5.3)
for Phala Cloud. Venice and NanoGPT must pass these sessions and the
receipts on to their own users for this to apply to them.

**Provider-side: use a TEE-only hostname.** Venice and NanoGPT can call the
gateway through `tee.redpill.ai` or `inference.phala.com`, or set
`aci_verified`, so that the measured gateway code refuses an upstream
without a TEE. This narrows residual exposure 1 for their users and does
not close it.

**Provider-side: emit the ACI/1 specification REPORTDATA.** Binding the
`workload_keyset_digest` rather than the signing-key address makes
`not_after`, `subject` and `tls_public_keys` hardware-anchored, which
closes residual exposure 7 for Venice and NanoGPT.

**Verifier-side: verify ACI receipts.** Fetch the signed receipt of each
E2EE v2 response and check its signature under a `receipt_signing_keys`
entry of the verified keyset and its hash of the exact response bytes
(ACI/1 §7, §9.3). This authenticates the response content, order and end
against a relay (residual exposure 10) for Phala Cloud. It cannot cover
NanoGPT: the receipt is fetched with the API key that made the gateway
request, which NanoGPT holds (ACI/1 §7.6).

**Verifier-side: corroborate the KMS root and gateway app id on-chain.**
Reading the dstack `KmsAuth` contract corroborates both pins, and the
per-app authorization identifies the private-ai-gateway rather than a
tenant of the same KMS. Pin the contract address and chain id rather than
the root value. Read finalized state through a multi-RPC quorum, the trust
model teep already uses for Proof of Cloud. This must fail closed and be
governed like other online collateral: skipped under `--offline`, subject
to `allow_fail`, never a silent return to the stale pin. Addresses residual
exposure 2.

**Verifier-side: pin the expected attestation format per model.** A
per-model expected-format pin, from the model listing at startup or cached
alongside the report, that fails closed when a later response changes a
model to a weaker format. Addresses residual exposure 3.

**Verifier-side: signed provenance for the gateway images.** For each
gateway image with signed build provenance, add a signed provenance entry
in `internal/provider/aci/policy.go`. Addresses residual exposure 6.

### Deployment Priority

1. The KMS root and app id corroboration, because the pins are the trust
   anchor for every ACI/1 authorization of the three providers.
2. The per-model format pin, because it is within teep's control and
   prevents an assurance downgrade of models that attest their own host.
3. Signed provenance for the gateway images, a small policy change.
4. The provider-side items, which teep cannot schedule.

---

## References

- **ACI/1 specification:** [`spec/aci.md` at `dd333b24`](https://github.com/Dstack-TEE/private-ai-gateway/blob/dd333b24324a96468bc19137fbcf6c45aeecc366/spec/aci.md); receipt timing (residual exposure 12): [`spec/aci.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/aci.md) and [`spec/e2ee-v2.md`](https://github.com/Dstack-TEE/private-ai-gateway/blob/8d0018f81e8dbadfe7b733bb294a0350f82b338c/spec/e2ee-v2.md) at `8d0018f8`
- **Related teep assessment:** [dstack_integrity.md](dstack_integrity.md)
- **Provider documents:** [Phala Cloud](../providers/phalacloud/phalacloud_support.md), [NanoGPT](../providers/nanogpt/nanogpt_support.md)
- **ACI/1 parsing and custody verification:** `internal/provider/aci/aci.go`, `internal/provider/aci/keyset.go`
- **Gateway image and measurement policy:** `internal/provider/aci/policy.go`
- **Replay coverage:** [Venice ACI/1 replay tests](../../internal/integration/venice_aci_test.go), [gateway ACI/1 replay tests](../../internal/integration/gateway_aci_test.go)

---

## Teep Status

**Gateway evidence:** Verified and enforced for the three providers. The
gateway TDX quote, `gateway_compose_binding`, `gateway_event_log_integrity`,
`gateway_tee_reportdata_binding` and `aci_key_custody` run fail-closed. An
ACI/1 response with an empty `evidence.quote` is rejected at the parser,
and a report with no verified gateway TDX result fails `evidence_verified`,
which no `allow_fail` entry can suppress.

**Host evidence:** The eleven core `tee_*` factors and
`intel_pcs_collateral`, `measured_model_weights`, `event_log_integrity`,
`cpu_id_registry`, `cpu_gpu_chain`, `aci_backend_named` and the model-tier
supply-chain factors (of which `compose_binding` and `component_recognition`
failed on 2026-11-14) are in `ACIDefaultAllowFail`, which an ACI/1 response
selects for Venice,
Phala Cloud and NanoGPT; the Venice list adds `nvidia_signature` and
`nvidia_nonce_client_bound` (residual exposure 11). Their other formats
keep their own lists. `gateway_cpu_id_registry` is in the same list, so a
Proof of Cloud outage does not block the gateway. For Phala Cloud,
`aci_session_verified` and `aci_receipt_verified` are not in
`PhalaCloudACIDefaultAllowFail`, so they are enforced.

**E2EE:** `provider.GatewayBindsE2EEKey` returns true for an ACI/1
response of Venice, Phala Cloud and NanoGPT, so their E2EE authorization
reads the gateway REPORTDATA factor; it returns false for their other
formats. Venice uses its own protocol. Phala Cloud and NanoGPT use E2EE v2
of the gateway with the secp256k1 suite (`aci.E2EE`, `e2ee.ACIv2Session`),
which binds each field to its path, the request model, nonce and timestamp,
and fails closed on an unencrypted content field and on content that E2EE
v2 does not encrypt, such as tool calls. A request that carries free text
in a field without an E2EE v2 field path (tool calls, tools, functions,
prediction, a JSON schema) is refused before it is sent. `aci_key_custody` requires the
signing key to be the keyset entry of that suite. The field coverage is in
[API support](../api_support.md#phala-cloud-and-nanogpt-e2ee-v2-of-the-private-ai-gateway).

**Pending:** receipt verification on `teep
verify --reverify` (residual exposure 10), and NanoGPT forwarding E2EE v2, which
it did not do on 2026-10-30 (residual exposure 9). If a provider passes on
attested sessions, teep should verify them and move the core factors out of
the allow-fail list for the models they cover.
