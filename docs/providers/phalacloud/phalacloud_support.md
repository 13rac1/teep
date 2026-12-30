# Phala Cloud Provider Support

Phala Cloud (RedPill) serves its TEE models through the dstack
private-ai-gateway, a TDX CVM that forwards each request to an upstream
inference service. teep verifies the gateway's ACI/1 attestation; it has no
attestation of the machine that runs the model. The shared gateway analysis
is in [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](../../attestation_gaps/aci_gateway.md),
and the limits of the ACI/1 specification are in
[ACI/1 Specification: Assurance Limits and Deployment Requirements](../../attestation_gaps/aci_specification.md).

**The authenticated keyset selects the encryption suite.** Standard and rapid
keysets that advertise v2.1 require v2.1 (historical fixtures record earlier
v2 exchanges; rapid v2.1 live operation remains unconfirmed). See
[TLS and E2EE](#tls-and-e2ee).

## Configuration

```toml
[providers.phalacloud]
base_url = "https://tee.redpill.ai"
api_key_env = "PHALA_API_KEY"
```

`PHALA_API_KEY` alone creates the provider with the base URL above. The base
URL must not carry a path; teep appends `/v1/...`.

## Routing

The base URL is a TEE-only domain of the gateway. The gateway's measured
configuration lists `tee.redpill.ai` and `inference.phala.com` as
`tee_only_domains`: for these hosts the gateway routes a request only to an
upstream that it verified as a TEE, and refuses the request otherwise
(ACI/1 §1.2). `api.redpill.ai` is not TEE-only; the gateway may route its
requests to upstreams without a TEE.

Observed on 2026-10-29 with an API key: both TEE-only hosts list the
same 22 models at `/v1/models`, a subset of the 65 models of
`api.redpill.ai`, and answer `/v1/attestation/report` with the same gateway
keyset. The gateway terminates TLS for every host in the gateway CVM and
selects the report's `downstream_tls_binding` by the requested host:
`tee.redpill.ai`, `inference.phala.com` and `api.redpill.ai` each receive the
keyset TLS entry for their own hostname (ACI/1 §4.2).

## Attestation evidence and binding

`GET /v1/aci/attestation?nonce=<client nonce>` returns the ACI/1 report of
the gateway (ACI/1 §4.1), the route that ACI/1 verifiers use. The report is
service-scoped: teep does not send the model. teep parses it with
`aci.ParseCanonical`, which requires exactly the members of §4.1 at every
depth; any other format, also the variants of the compatibility route
`/v1/attestation/report`, fails.

- The gateway TDX quote is verified in the gateway tier. Its REPORTDATA is
  sha256 of the ACI/1 §3.2 statement over the workload keyset digest and the
  client nonce, followed by 32 zero bytes (`aci.StatementReportDataVerifier`,
  `gateway_tee_reportdata_binding` and `aci_keyset_binding`, both enforced).
  Teep recomputes the digest over the complete keyset. The quote covers
  the E2EE, receipt and TLS keys and `not_after`.
- The keyset must include exactly one v2 secp256k1 key for custody checks.
  teep rejects duplicate entries even if the first entry has an empty key.
- The report echoes no nonce: `nonce_match` and `gateway_nonce_match` fail
  and are allowed. Freshness rests on `gateway_tee_reportdata_binding`.
- `aci_key_custody` verifies the dstack-KMS chain of the secp256k1 key to
  an accepted pair of KMS root and gateway app id of the private-ai-gateway,
  which Venice and NanoGPT also use (`aci.GatewayPins`). A root is accepted
  only with the app ids of its own pair.
- `gateway_compose_binding` (enforced) accepts a gateway MRConfigID of
  version 1, and of version 3 with the launch document of a CVM without
  GPUs (`attestation.VerifyGatewayComposeBinding`). The dstack-0.6.7
  gateway of `rapid.inference.phala.com` has version 3.
- The report carries no GPU evidence. The GPU factors (`nvidia_signature`,
  `nvidia_nonce_client_bound` and the others) fail and are allowed.
- `aci_backend_named` fails: the report binds no backend for the requested
  model.
- `tls_key_binding` (enforced): the keyset must list exactly one TLS key
  for the base URL host. An empty fingerprint still counts as an entry.
  `downstream_tls_binding` must name the same host
  and key, and the certificate key of the connection that carried the
  report must equal it (`aci.TLSKeyForDomain`). A report fetched over a
  connection of another key, or over plain HTTP, fails.
- Every successful inference response must carry the verified
  `X-ACI-Keyset-Digest` (ACI/1 §5.2). A response without it, or of another
  digest, fails before teep relays it, and the authorization ends so that
  the next request verifies again: replicas can serve another member of
  the same renewal family, which keeps continuity, or another keyset,
  which becomes a new authorization (§3.1). See [Receipts](#receipts) for
  the reason. An error response is relayed without this check.

## Attested sessions

The gateway forwards a request to an upstream that serves the model and
records each upstream that it verified in an attested session (ACI/1 §8).
For qwen/qwen3.8-27b these were Phala's own model CVM (the gateway's
verifier label is `private-ai-verifier/phala-direct/v1`) and Chutes
instances. For other models the gateway also records the NEAR AI cloud
gateway (`private-ai-verifier/near-ai-gateway/v1`), whose evidence covers
the NEAR AI gateway and not the model host behind it. teep verifies a
bounded set of the sessions and pins them on
every request; the gateway then serves the request only through a pinned
session (ACI/1 §5.3, §9.2).

At each full verification of an authorization, the attester lists the
sessions of the model (`GET /v1/aci/sessions?model=`) and fetches session
records (`GET /v1/aci/sessions/{id}`):

- The bundles of the Phala model CVM, at most 4 (one was listed on
  2026-11-01 and two on 2026-11-02, 276 KB each), then Chutes bundles and
  then NEAR AI gateway bundles, each by the number of sessions they cover,
  largest first, while the fetched records stay within 8 MiB (a constant).
  A NEAR AI gateway record therefore cannot use the limit before a Chutes
  bundle is fetched. Sessions that the gateway established from one
  evidence fetch share their evidence; one GET per bundle gives every
  session of the bundle, whose records teep rebuilds and checks against
  their ids (`aci.RebuildSession`).
- Such a GET starts only while the rest of the limit holds the largest
  of these records fetched so far, because the gateway sends a whole record
  even when teep stops reading.
- Sessions of another verifier or with an unsupported extension channel
  binding (such as `proxy_image_sha256`) are refused per entry and not
  fetched: teep does not verify their evidence or bindings.
- Every session request carries the API key, so it goes over a client
  pinned to the TLS key that the report binds, before any request bytes,
  and each response must have come over that key. `teep verify --capture`
  records these requests, and replay checks the recorded TLS key.
- The sessions of one bundle share one decoded evidence, and teep drops
  the parsed records after it rebuilds the bundle.

teep checks each record: its id is `hex(sha256(JCS(record)))`, its
`evidence.data` hashes to `evidence.digest`, and it has every member of
§8.2 at every depth (`aci.ParseSession`). Then `phalacloud.SessionAuditor`
verifies the evidence; every check is enforced, and a session that fails
one is not pinned:

1. The TDX quote: structure, Intel certificate chain, signature, debug off,
   and online a TCB that is UpToDate.
2. MRTD and MRSEAM: the Phala model CVM against the dstack base list, the
   MRTD of dstack-0.6.3, 0.6.4 and 0.6.7 and the MRSEAM of TDX module
   2.0.20, which no other provider accepts (`modelCVMMeasurementPolicy`),
   a Chutes instance against the Chutes list, the NEAR AI gateway against
   the MRTD and MRSEAM of the nearcloud gateway list
   (`nearcloud.DefaultGatewayMeasurementPolicy`).
3. REPORTDATA with the session's own nonce: for the Phala model CVM
   sha256(signing_address ‖ tls_cert_fingerprint) and the gateway's request
   nonce, with an ecdsa address that binds the signing key; for Chutes
   sha256(nonce_hex + e2e_pubkey); for the NEAR AI gateway
   sha256(signing_address ‖ tls_cert_fingerprint) and the verifier's
   request nonce (`nearcloud.GatewayReportDataVerifier`).
4. The channel binding names the TLS key of the Phala model CVM or of the
   NEAR AI gateway, or the ML-KEM key of one Chutes instance, in the
   evidence; the identity of the Phala model CVM or the NEAR AI gateway
   names its signing address. A NEAR AI gateway session must have the
   endpoint `https://cloud-api.near.ai`.
5. The GPU evidence, verified locally with the session nonce, without NRAS:
   the certificate chain and SPDM signature of every GPU must verify, as for
   `nvidia_signature`. The evidence of the NEAR AI gateway has no GPU
   evidence, and it does not cover the model host to which the gateway
   forwards the request. The audit checks no GPU for it.
6. For every Phala model CVM and the NEAR AI gateway, the event-log replay
   of RTMR0-3 and the compose binding. For the NEAR AI gateway, first the
   MRTD, RTMR1 and RTMR2 of the dstack-0.5.15 release image together
   (`checkNearGatewayImage`): MRTD alone does not tell a release image from
   a dev image built from the same source. The values were reproduced from
   the published image (see
   [measurement allowlists](../../measurement_allowlists.md)) and are the
   `os` values of `measurements.json` of the `Dstack-TEE/private-ai-gateway`
   release `gateway-stable-2026-12-07`. The audit checks no RTMR0 of the
   NEAR AI gateway: RTMR0 measures the CPU and memory of the VM. For one with the dstack 0.6 MRTD, first the RTMR1 and
   RTMR2 of the dstack-0.6.3, 0.6.4 or 0.6.7 release image
   (`checkDstack06Image`, see
   [measurement allowlists](../../measurement_allowlists.md)). A dev
   image has the same MRTD and a different `dstack.rootfs_hash` in the
   kernel command line that RTMR2 measures. An MRConfigID of version 1 is 0x01 and
   sha256(app_compose). A dstack 0.6 VMM writes version 3 when app_compose
   has a `key_provider_id`, and version 1 when it has none
   (`mr_config_version` in dstack `vmm/src/app/mr_config.rs`). Version 3
   is 0x03 and the hash of a launch document that the quote does not
   carry. teep builds the document that the dstack VMM builds: compose_hash,
   key_provider, key_provider_id and, from manifest version 3, the init
   script hashes from app_compose; app_id, instance_id and gpu_policy_hash
   from the RTMR3 events of the replayed log
   (`attestation.VerifyModelCVMComposeBinding`). Each of these events must occur
   once, with the payload length that dstack writes: 20 bytes for `app-id`
   and `instance-id`, 32 bytes for `gpu-policy-hash`. For version 3,
   app_compose must name `key_provider` (`none`, `kms`, `local` or `tpm`),
   a non-empty hex `key_provider_id`, a `manifest_version` string in
   canonical form, and `init_script`, if present, as a list. dstack also
   reads a compose without `key_provider` (from `kms_enabled`), with a
   numeric version, with `init_script` as one string, or with
   `no_instance_id` (an empty `instance-id` event); teep refuses those.
   teep refuses every other MRConfigID version by name, including version 2
   and an MRConfigID of zero bytes, which the dstack guest accepts. A
   refusal names the expected and observed MRConfigID.

The parts of a session's evidence must have exactly the members that teep
reads. A NEAR AI gateway bundle is the gateway section of
`https://cloud-api.near.ai/v1/attestation/report` for the verifier's nonce;
its `provider` must be `nearai`, its `trust_boundary` `near-ai-gateway`
and its `signing_algo` `ecdsa`, and the values that it states twice must
agree. For a Chutes bundle these include the newer members of the Chutes
evidence response: `excluded_instance_ids`, and for each entry `tee_type`
(`tdx`), `signature` and `attested_body`. teep decodes `attested_body` of
the bound instance and requires that its quote (under `tdx_quote` or
`quote`) is the entry's quote and that its nonce is the nonce of the
evidence request. teep does not verify `signature`: Chutes publishes no
key for it.

A NEAR AI gateway session that passes the audit is pinned only when the
session list holds no session of a model host, of any verifier
(`listsModelHost`). Otherwise teep refuses the gateway session without
fetching its record or auditing its evidence: when a model host session
passes, so that the gateway cannot route the request to a model host that
teep did not verify, and when every model host session is refused, so that
the model is blocked as it is without a gateway session.

`aci_session_verified` (enforced) passes when at least one session passes.
Its detail lists the checks that the audit made for every pinned session:
the channel binding, the quote, online the collateral and TCB, the MRTD and
MRSEAM against the built-in list of the upstream, REPORTDATA with the
session nonce, the GPU evidence when no pinned session is of the NEAR AI
gateway, and, when every pinned session is a Phala model CVM or the NEAR AI
gateway, the event-log replay and the compose binding, with RTMR1 and
RTMR2 of a release image when every one has the dstack 0.6 MRTD (check 6),
and MRTD, RTMR1 and RTMR2 of the dstack-0.5.15 release image when every
pinned session is of the NEAR AI gateway.
The rest of the workload policy of the upstream (RTMR0, RTMR3, the RTMRs of
other images, the compose content and the container images) is not checked.
These checks do not pass the factors of the inference host (see
[Factor enforcement](#factor-enforcement)).

`aci_session_host_attested` (allowed to fail) passes when the evidence of
every pinned session covers the model host. It fails when a pinned session
is of the NEAR AI gateway, whose evidence covers the gateway and not the
model host behind it, and its detail names the verifier. It is skipped when
no session is pinned.

The report and the authorization carry the ids of the passed sessions, and
every Phala Cloud request carries them in `provider.aci_session_ids`; a
request without a verified session is not sent, and a client's own `aci_`
constraint fails. Sessions stay pinned until the authorization is
invalidated or evicted; teep applies no session expiry to requests. A
refusal of the pinned sessions (`session_not_accepted`, HTTP 412) ends the
authorization generation, and teep sends the request at most once more
after a new verification (see
[retry contracts](../../transport/retries.md)).

Observed on 2026-11-01: the gateway served a request pinned to the Phala
model CVM session and two Chutes sessions. Before the October 2026 Chutes
measurements were allowed, only the Phala model CVM session passed, and the
gateway refused a pin with it alone (HTTP 412 `session_not_accepted`); its
error named the Chutes model id `Qwen/Qwen3.8-27B-TEE`.

Observed on 2026-11-03: four models list only Phala as provider
(`qwen/qwen-2.5-7b-instruct`, `phala/gemma-4-26b-a4b-uncensored`,
`phala/qwen3.8-27b-uncensored` and `jaredpalmer/kev-4b`), and each session
list held one Phala model CVM session. For `qwen/qwen-2.5-7b-instruct`, two
lists 76 seconds apart held two different sessions, each established at
the time of its list request. A `teep verify` run audited and pinned the
listed session; the gateway refused the pinned request with HTTP 412
`session_not_accepted` ("pinned sessions may have been superseded by
re-verification"), and it refused the retry after a new verification in
the same way. teep therefore fails closed for that model: no request is
served. The other three models were not sent a request.

## Receipts

[Phala Cloud stream endings](stream_endings.md) lists every way a streamed
response can end, with what teep checks and when the authorization ends.

`teep serve` requires a signed ACI receipt that verifies for every
successful Phala Cloud response (ACI/1 §7, §9.3), and `teep verify` requires
one for its probe response. teep hashes the response
bytes as they arrive, before decryption. After the response ends, it
fetches `GET /v1/aci/receipts/{X-Receipt-Id}` over the pinned connection
pool with an API key. The gateway can store a receipt after the
response ends, so HTTP 404 gets another attempt: at most 3 attempts, 200 ms
apart. Then `aci.VerifyReceipt` checks:

1. The ed25519 signature over the JCS form of the receipt without
   `signature`, under the `receipt_signing_keys` entry of the verified
   keyset that `key_id` names.
2. `workload_keyset_digest` is the digest of the verified keyset, and
   `served_at` is not past the keyset `not_after`.
3. `endpoint`, `method` and `model` are those of the request.
4. `response.returned.body_hash` is the sha256 of the response bytes that
   teep received.
5. `request.received.body_hash` is the sha256 of the request that the
   gateway restored (E2EE v2 §8). V2.1 requires this comparison. For v2,
   teep checks it when it can reproduce the request (see below).
6. Exactly one `upstream.verified` event states `result: "verified"`
   and `required: true`. Its `model_id` matches the receipt model exactly
   and its pinned session covers `served_at`. Teep has no trusted alias
   mapping for this route. Multiple events cannot identify which attempt
   served the response.
7. The signed `request.forwarded` hash is present, excludes an empty body
   and differs from
   `request.received`. Every request pins sessions. The gateway must remove
   the pin before forwarding. A difference alone cannot prove removal.

Teep does not compare `chat_id`. See [changes to the forwarded request](../../attestation_gaps/aci_gateway.md#changes-to-the-forwarded-request)
for the limits of the signed hashes.

Teep evaluates `aci_request_transformation_verified` separately. For each
verified receipt, teep must reproduce the received body hash and match
the final hash to the [expected forwarded body](../../../internal/provider/aci/transformation.go).
Teep removes only `provider.aci_session_ids` and omits `provider` if empty.
It keeps the other fields and uses compact JSON. For E2EE it starts with
the restored plaintext, including the requested streaming mode on the wire.
An intermediate hash cannot substitute for the final hash.

Other changes, including different serialization or private cache fields,
fail this factor. Phala Cloud allows that failure by default and emits a
warning on each failing response; omitting the factor from `allow_fail`
enforces it while preserving separate receipt checks. Teep never reuses a
transformation result across responses.

A non-stream response reaches the client only after its receipt verifies,
whereas a stream delivers chunks before the final receipt check runs under a
teep-owned 30-second context. Content already streamed cannot be recalled; a
gateway-caused receipt failure ends the authorization generation so the next
request verifies again.

For v2.1, teep checks each event's MAC before delivery (authenticating one
object and its metadata) while the final receipt authenticates complete stream
bytes and order. For v2, the receipt also provides response authentication
beyond pinned TLS.

In v2, the first chunk with a choice pins the response ID across subsequent
chunks (including usage events); in v2.1, teep checks the ID on every chat
object. Both suites reject duplicate members and case variants of known fields
(including `usage.completion_tokens`) before delivery and omit IDs and unknown
delta names from error strings.

When a stream ends early, errors mid-flight, or loses its client after content
delivery starts, teep applies the bounded drain, receipt polling, and
generation-invalidation matrix in [Phala Cloud stream endings](stream_endings.md).
Client disconnect before any content is delivered cancels the upstream request
immediately without checking a receipt.

A receipt failure logs at error level (`response receipt check failed`, and
`content was relayed before the receipt check failed` when a stream failed).

In `teep verify`, once the probe receives HTTP 200 with the verified keyset
digest and an event stream, every outcome other than a verified receipt fails
`aci_receipt_verified` (the gateway cannot choose a failure that skips the
check). A non-200 response, mismatched digest, or non-stream content type fails
`e2ee_usable` and leaves `aci_receipt_verified` as a deferred skip.

Invalid receipts, missing `X-Receipt-Id`, and non-200 2xx statuses end the
used authorization generation (non-200 2xx statuses are refused before relay).
An unserved receipt (HTTP 404 through the polling window, another HTTP status,
or a connection failure) ends the generation after stream delivery, while
non-stream responses fail the request and retain the generation unless origin
TLS authentication failed on the receipt `GET`.

Teep checks service statements (signature, keyset, `served_at`, response hash,
cited session) before request statements so a receipt for another request
cannot terminate verification early.
Then:

- A receipt that names another endpoint, method or model ends the
  generation for a stream, whose content went out, and fails a non-stream
  request. The gateway writes them from the request it received, and the
  `model` of the receipt from the `model` that the client sent.
- A receipt whose request hash differs from the request that teep sent
  fails the request and keeps the generation, for a stream too. teep
  builds the gateway's form of the request from the client's request, and
  one client must not end the authorization of the others.

A response of another keyset (a changed `X-ACI-Keyset-Digest`) fails before
teep relays it, and the generation ends. ACI/1 §5.2 lets the gateway finish a response in
flight under the new keyset; that rule describes the gateway. The receipt
of that response is signed under a keyset that teep has not verified, so
teep cannot authenticate the response, and it verifies the new keyset
before the next send.

The request hash: the gateway parses the wire body with serde_json, keeping
the member order, puts the plaintext in place of each ciphertext, and writes
the result with `serde_json::to_vec`. teep writes the same form
(`aci.RestoredRequestHash`). Without E2EE, the gateway hashes the wire body
as received, and so does teep. V2.1 refuses the request before sending
if teep cannot reproduce the restored hash. V2 omits that comparison when
the body has a value on which Go and serde_json can write different bytes:
a number that is not an integer within i64 or u64 or a decimal fraction in
shortest form (magnitude 1e-4 to 1e15, at most 15 significant digits),
U+2028 or U+2029 in a string, or invalid UTF-8. The debug record
`receipt verified` states `request_hash_checked`.

### Receipt latency and session-audit bounds

Each successful Phala Cloud response performs one receipt `GET` (plus bounded
404 retries when storage lags); non-stream responses wait for receipt
verification before returning to the client. Skipping receipt verification was
declined because E2EE v2 responses would remain unauthenticated against a
TLS-position intermediary (see [ACI gateway gaps](../../attestation_gaps/aci_gateway.md#relay-and-compatibility-route-gaps)).

Session auditing fetches a bounded subset of upstream evidence (8 MiB bundle
cap) rather than every advertised session bundle (which can exceed 39 MB and
dozens of Intel PCS calls for multi-session Chutes backends) or only Phala
model CVM sessions (which the gateway can reject with HTTP 412
`session_not_accepted` when routing requires Chutes sessions).

## TLS and E2EE

[Section 10.1](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/spec/e2ee-v2.md#L309-L328)
requires v2.1 if any entry in the quote-bound keyset lists it. A shared
key ID or a different unsigned version list cannot change this requirement.
Teep verifies both KMS signature chains against the accepted root and
application. The X25519 role must identify the selected public key.
The KMS signs that role's secp256k1 counterpart. The separate
`aci_x25519_derivation` factor fails because the gateway does not prove
[X25519 derivation](../../attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody).
Phala Cloud allows that failure by default. Remove the factor from the
effective `allow_fail` list to require proof. Missing keys, an unsupported
suite or an invalid binding still prevent encrypted requests.

When the keyset also lists [OHTTP](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/spec/ohttp-e2ee.md#21-the-gateway-key),
teep requires a separate v2.1 key and rejects key-ID collisions with the
selected v2.1 key. Teep does not select OHTTP for inference or verify custody
of the OHTTP private key.

A v2.1 session uses a fresh request secret, binds the reply key and
authenticates each JSON response object. See [field coverage](../../api_support.md#canonical-aci-v21).
The standalone probe uses encryption even if the operator configures
`serve` for pinned TLS only. teep never changes modes on failure.

When all entries use known v2 suites, teep encrypts Phala Cloud chat
requests with E2EE v2 of the gateway, the
secp256k1 suite, to the gateway E2EE key that the gateway quote binds
(`gateway_tee_reportdata_binding`, `aci_key_custody`). E2EE is enabled by
default. The field coverage and the fail-closed rules are in
[API support](../../api_support.md#phala-cloud-and-nanogpt-aci1-private-ai-gateway).
A model that answers with another attestation format, and the embeddings
endpoint, fail closed while E2EE is enabled.

Requests go over TLS 1.3 to the base URL host, with WebPKI and Certificate
Transparency enforced. Phala Cloud is a TLS-binding provider: the
authorization holds the report, the gateway E2EE key and the transport
identity (the base URL host and its keyset TLS key) together, and
inference connections are pinned to that key before any request bytes are
sent, with the pool rules of the
[transport reference](../../transport/README.md). Although
`/v1/aci/attestation` is service-scoped, teep audits per-model
`attested_sessions` and scopes Phala Cloud authorizations per model and host
authority. The receipt check authenticates complete responses (see
[Receipts](#receipts)), and the TLS pin keeps a
party that holds only another certificate for the host off the path. Phala
Cloud requests use the user's API key, so teep can fetch their receipts
(ACI/1 §7.6).

## Supply chain

`phalacloud.SupplyChainPolicy` lists the gateway images
(`aci.GatewayImages`), compose-pinned: the gateway quote's MRConfigID measures
the compose manifest that pins each image by digest. It lists no model-tier
image, so a dstack-format response fails `component_recognition`.

## Factor enforcement

The ACI/1 report selects `PhalaCloudACIDefaultAllowFail`: the list shared with
Venice and NanoGPT (`ACIDefaultAllowFail`) without `tls_key_binding`, which
is enforced, and with the GPU signature and nonce factors, because the
report carries no GPU evidence, and `nonce_match` and
`gateway_nonce_match`, because the report echoes no nonce, and
`aci_session_host_attested`, because the evidence of a NEAR AI gateway
session does not cover the model host. Phala Cloud also allows failures
of `aci_request_transformation_verified` and `aci_x25519_derivation`.
The report carries no quote of the inference host, so its factors (the
`tee_*` factors, `compose_binding`, `event_log_integrity` and the `nvidia_*`
factors) fail and are allowed, also when the session audit made a check of
the same subject. The audit checks the MRTD and MRSEAM against a built-in
list, not `mrtd_allow` and `mrseam_allow`, and the REPORTDATA and GPU
evidence against the session nonce, not the client nonce. A user who
enforces one of these factors blocks every Phala Cloud model.
`aci_session_verified` and `aci_receipt_verified` are enforced.
Both receipt and transformation checks remain deferred and do not block when there
is no probe receipt to check: in `teep serve`, which checks the receipt of
every response instead, in `teep verify` when the report blocks inference
requests (teep sends no probe then), without an API key, with `--offline`
(an offline run sends no probe), for a model that the probe does not cover
(see [Known limitations](#known-limitations)), and when the probe fails before teep accepts the response headers.
After teep accepts the headers, even an interrupted stream requires a
receipt check. Replay retains recorded failures and defers recorded
successes. A capture without a transformation result cannot establish
a successful transformation.

## Known limitations

- With a valid keyset, `teep verify` tests E2EE with one chat completion, called the probe. It
  sends no probe to the four Phala Cloud models whose output modality is not
  text, and it logs a warning. Those models are
  `black-forest-labs/flux.2-klein-4b`, `openai/whisper-large-v3`,
  `mistralai/voxtral-small-24b-2507` and `jaredpalmer/kev-4b`, listed in
  `unprobedKinds` in
  [`internal/provider/phalacloud/kinds.go`](../../../internal/provider/phalacloud/kinds.go).
  `e2ee_usable` and `aci_request_transformation_verified` (allowed to fail)
  and `aci_receipt_verified` (enforced) stay skipped and do not block. A model that is not in that table gets the
  probe. `teep serve` has no path for the endpoints of these models. See
  [Phala Cloud Model Endpoints: No Endpoint Field in the Model List](../../attestation_gaps/phalacloud_model_endpoints.md).
- For a model whose gateway session is replaced at each re-verification,
  the pin is refused and teep serves no request (observed on 2026-11-03;
  see [Attested sessions](#attested-sessions)).
- The client nonce does not reach the upstream: a session is a snapshot of
  the gateway's verification at `established_at`, with the gateway's own
  nonce. teep pins sessions that a verification passed until the
  authorization ends.
- teep checks RTMR1 and RTMR2 of a Phala model CVM only with the dstack 0.6
  MRTD, and has no policy for RTMR0, RTMR3, the compose content and the
  container images. A dstack 0.6 release other than 0.6.3, 0.6.4 and 0.6.7
  is refused until its values are added. teep checks only MRTD, MRSEAM,
  RTMR1 and RTMR2 of a Chutes instance. It sends no Sigstore, Proof of
  Cloud or NRAS request for a session.
- The bounded set narrows routing to the pinned upstreams (see the point of
  discussion).
- A model whose session list holds only sessions of the NEAR AI gateway is
  served through a model host that no evidence covers, with no GPU
  evidence.
  `aci_session_host_attested` fails for it and is allowed to fail. See
  [ACI Gateway: Inference Host and Upstream Gaps](../../attestation_gaps/aci_gateway.md#inference-host-and-upstream-gaps).
- With v2-only keysets, E2EE encrypts only message content in requests. Teep refuses
  [unsupported free text](../../api_support.md#phala-cloud-and-nanogpt-aci1-private-ai-gateway),
  including nonempty `messages[].reasoning` and `messages[].reasoning_content`.
  Teep also refuses responses with tool calls.
  Not encrypted: the top-level `model`, `messages[].name`, `stop`, `tool_choice` and the top-level `function_call` (which name a function), and other
  [supported request parameters](../../api_support.md#aci-chat-request-fields).
  Teep refuses unknown request fields when ACI encryption is enabled.
- A stream is relayed before teep checks its receipt. A failed or missing
  check is reported after delivery: it is logged and ends the authorization
  generation. It does not withdraw the content that the client has.
- With v2-only keysets, teep omits the request hash check for a value that
  serde_json can write in another form (see [Receipts](#receipts)).
- Replay keeps recorded failures. It cannot verify a receipt again or
  establish successful v2.1 decryption from a recorded verdict. A capture
  does not contain the request secret.

## Test coverage

- **Canonical report, keyset, and TLS binding:**
  [`internal/provider/aci/canonical_test.go`](../../../internal/provider/aci/canonical_test.go),
  [`internal/provider/phalacloud/phalacloud_test.go`](../../../internal/provider/phalacloud/phalacloud_test.go),
  and [`internal/provider/phalacloud/aci_test.go`](../../../internal/provider/phalacloud/aci_test.go)
  verify canonical `/v1/aci/attestation` parsing, `REPORTDATA` statement
  binding, TLS SPKI pinning, and gateway image policy.
- **E2EE v2 and v2.1 encryption and vectors:**
  [`internal/e2ee/aciv2_test.go`](../../../internal/e2ee/aciv2_test.go),
  [`internal/e2ee/aciv21_test.go`](../../../internal/e2ee/aciv21_test.go),
  [`internal/provider/aci/e2ee_test.go`](../../../internal/provider/aci/e2ee_test.go),
  [`internal/verify/e2ee_aciv2_test.go`](../../../internal/verify/e2ee_aciv2_test.go),
  and [`internal/proxy/aciv2_cache_test.go`](../../../internal/proxy/aciv2_cache_test.go)
  verify AAD test vectors, v2/v2.1 round trips, and fail-closed rejection of
  plaintext or non-ACI formats.
- **Attested sessions and MRConfigID v3:**
  [`internal/provider/aci/session_test.go`](../../../internal/provider/aci/session_test.go),
  [`internal/provider/aci/pin_test.go`](../../../internal/provider/aci/pin_test.go),
  [`internal/provider/phalacloud/session_audit_test.go`](../../../internal/provider/phalacloud/session_audit_test.go),
  [`internal/provider/phalacloud/sessions_test.go`](../../../internal/provider/phalacloud/sessions_test.go),
  and [`internal/attestation/compose_v3_test.go`](../../../internal/attestation/compose_v3_test.go)
  cover bounded bundle selection, Phala/Chutes/NEAR-gateway session audits,
  `provider.aci_session_ids` pinning, and dstack 0.6 MRConfigID v3 documents.
- **Receipts, restored hashes, and stream endings:**
  [`internal/provider/aci/receipt_test.go`](../../../internal/provider/aci/receipt_test.go),
  [`internal/provider/aci/restored_test.go`](../../../internal/provider/aci/restored_test.go),
  [`internal/provider/aci/receipt_fetch_test.go`](../../../internal/provider/aci/receipt_fetch_test.go),
  [`internal/provider/aci/response_hash_test.go`](../../../internal/provider/aci/response_hash_test.go),
  [`internal/proxy/authorized_phalacloud_test.go`](../../../internal/proxy/authorized_phalacloud_test.go),
  [`internal/proxy/authorized_keyset_test.go`](../../../internal/proxy/authorized_keyset_test.go),
  [`internal/verify/tls_probe_phalacloud_test.go`](../../../internal/verify/tls_probe_phalacloud_test.go),
  and [`internal/verify/e2ee_keyset_digest_test.go`](../../../internal/verify/e2ee_keyset_digest_test.go)
  cover signed receipt checks, `X-ACI-Keyset-Digest` enforcement, stream drain
  and disconnect behavior, and standalone probe capture.
- **Offline fixture replay:**
  [`internal/integration/phalacloud_canonical_test.go`](../../../internal/integration/phalacloud_canonical_test.go)
  replays captured `tee.redpill.ai` (dstack 0.5) and `rapid.inference.phala.com`
  (dstack 0.6.7 MRConfigID v3) sessions and custody pins, alongside
  [`internal/proxy/gateway_aci_test.go`](../../../internal/proxy/gateway_aci_test.go)
  and [`internal/proxy/gateway_compose_internal_test.go`](../../../internal/proxy/gateway_compose_internal_test.go).
