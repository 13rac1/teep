# Phala Cloud Provider Support

Phala Cloud (RedPill) serves its TEE models through the dstack
private-ai-gateway, a TDX CVM that forwards each request to an upstream
inference service. teep verifies the gateway's ACI/1 attestation; it has no
attestation of the machine that runs the model. The shared gateway analysis
is in [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](../../attestation_gaps/aci_gateway.md),
and the limits of the ACI/1 specification are in
[ACI/1 Specification: Assurance Limits and Deployment Requirements](../../attestation_gaps/aci_specification.md).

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
  `gateway_tee_reportdata_binding`, enforced). teep recomputes the keyset
  digest from the keyset, so the quote binds every keyset field: the E2EE,
  receipt and TLS keys and `not_after`.
- The E2EE key is the single keyset entry of the E2EE v2 secp256k1 suite.
  teep rejects duplicate entries even if the first entry has an empty key.
- The report echoes no nonce: `nonce_match` and `gateway_nonce_match` fail
  and are allowed. Freshness rests on `gateway_tee_reportdata_binding`.
- `aci_key_custody` verifies the dstack-KMS custody chain of the E2EE key to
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
   refusal names the expected and the actual MRConfigID.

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
   gateway restored (E2EE v2 §8), when teep can reproduce it (see below).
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

A non-stream response reaches the client only after its receipt verifies.
A stream is relayed to the client before its receipt is checked: teep
checks the receipt after the stream ends. The property is: every response
that delivered content has its receipt checked, and a failure of that check
that the gateway causes ends the authorization generation, so the next
request verifies again. Content that was already streamed cannot be
recalled. The receipt fetch and check run under a context that teep owns,
bounded to 30 seconds, so a client that hangs up does not decide their
result.

For Phala Cloud streams, per-response authenticity is reactive, not
preventive. Streamed content reaches the client before its receipt is
checked. The check finds a forged or altered stream after it was
delivered, and ends the authorization generation; it does not prevent the
delivery. A gateway can deliver one forged stream in this way once per
verification: the next request verifies again, and a gateway that passes
the verification can do it again. A non-stream response is held until its
receipt verifies, so it is not delivered before the check. The gateway
publishes no signed statement about a stream before its end, so a client
that leaves early cannot check what it received (see [relay and compatibility-route gaps](../../attestation_gaps/aci_gateway.md#relay-and-compatibility-route-gaps) of
the [gateway gap document](../../attestation_gaps/aci_gateway.md)).

When the relay of a stream fails after content went out, teep names the
client only from positive evidence:

- The relay error is the error of the write to the client (except a write
  that failed on teep's own write deadline while the client was still
  connected), or of the client's own request context, which has ended (the
  client hung up; a client timeout shows as a hang-up, because teep serve
  sets no deadline on the incoming request). teep stops writing to the
  client, keeps the upstream request, and reads the rest of the stream to
  its end within a drain bound of 2 minutes and 16 MiB from the client's
  end, then checks the receipt over the whole response. teep did not cancel
  the upstream request, so the gateway sees a complete stream and must
  publish its receipt. A stream that does not end within the bound, and a
  receipt that is not served or does not verify, are the gateway's failure
  and end the generation; an honest gateway keeps it, so that one client
  cannot force a new verification for every client. An abandoned stream is
  read to its end within the bound, which uses upstream tokens, bandwidth
  and a connection.
- In v2, teep compares response IDs on chunks with choices. Teep refuses a
  changed ID and omits both values from the error because either can
  contain private data. Teep also omits unrecognized delta member names
  from v2 errors.
- Every other relay error is the gateway's: a reset, also after `[DONE]`,
  a cut, a stream that does not parse (an error event, an error object,
  data that is not JSON, a line over 1 MiB, data after `[DONE]`), and
  teep's own deadline for the attempt, also when a write to the client
  fails on it. teep reads the rest of the response under its own bound of
  30 seconds, so a gateway that ended its stream badly but signed what it
  sent still verifies, and checks the receipt against every byte read from
  the gateway; the receipt fetch then has its own bound of 30 seconds. The
  upstream request runs 30 seconds longer than teep's attempt deadline,
  which bounds the relay and the writes, so this read works after teep's
  own deadline too. A stream must end within those 30 seconds after teep's
  attempt deadline (30 minutes for a stream), and within 1 MiB after the
  relay stopped; a longer one is the gateway's failure, also when it is
  honest. The upstream attempt does not
  run on the client's context: teep claims it for this read first, so a
  client that closes when it reads teep's error event does not cut the
  read. A client that left before teep claimed it is the previous item. The receipt covers the whole
  response, so a stream cut before its end does not verify, also when the
  network cut it; that costs one new verification.
- A gateway that sends content and then stops until the client gives up
  runs into the drain bound after the client left: the read ends, the
  receipt does not cover a stream cut before its end, and the generation
  ends.
- A client that leaves before any content reached it cancels the upstream
  request; nothing reached the client, and no receipt is checked.

After a stream that failed or that the client left, the gateway can delay
its receipt until its backend reaches its end, so teep retries an HTTP 404
from the receipt route until the fetch's 30-second bound, with a delay that
starts at 200 ms and doubles up to 2 seconds. After a stream that ended
cleanly, the gateway publishes the receipt with the end of the stream, and
teep makes 3 attempts 200 ms apart.

A failure is logged at error level (`response receipt check failed`, and
`content was relayed before the receipt check failed` for a stream whose
relay failed).

In `teep verify`, the receipt of the probe is the factor
`aci_receipt_verified`. Once the probe response is HTTP 200 with the
verified keyset digest and an event stream, every outcome except a
verified receipt fails it: a missing or malformed receipt id or receipt, a
receipt that the gateway does not serve, a failed check, a failed receipt
request, a reset, a stream without `[DONE]`, and content that does not
decrypt. The receipt is checked over the whole response where teep can
read it, and over the bytes that arrived where it cannot. The gateway
under test cannot choose a failure that skips the check. A network fault
can also fail the receipt request; the detail then says to run again. The
detail of a verified receipt states whether the request hash was checked.
A response that is not HTTP 200, serves another keyset digest or is not an
event stream fails `e2ee_usable`, and the receipt factor is a deferred
skip.

A receipt whose signature, keyset, response hash, cited session or
`served_at` does not verify, a malformed receipt, and a response without
one `X-Receipt-Id` end the authorization generation that the request used.
A response with a 2xx status other than 200 is refused before teep relays
anything, and the generation ends: teep checks the keyset digest, decrypts
and checks the receipt only for 200, and a client takes any 2xx for
success. The gateway passes the status of the model backend through.
For a stream, a receipt that the gateway does not serve (HTTP 404 on 3
attempts, another HTTP status, or an ordinary connection failure) ends the
generation too, because the content already went out. For a non-stream
response, which teep holds until its receipt verifies and which the client
does not get otherwise, it fails the request and keeps the generation.
If TLS authentication of the origin fails on the receipt GET, teep removes
the generation used in either mode. A replacement remains valid.

teep checks the service's own statements (signature, keyset,
`served_at`, response hash, cited session) before the statements about the
request, so a receipt for another request cannot stop the check early.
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
as received, and so does teep. teep does not check the request hash when
the body has a value on which Go and serde_json can write different bytes:
a number that is not an integer within i64 or u64 or a decimal fraction in
shortest form (magnitude 1e-4 to 1e15, at most 15 significant digits),
U+2028 or U+2029 in a string, or invalid UTF-8. The debug record
`receipt verified` states `request_hash_checked`.

## Point of discussion: one receipt GET per request

Each successful response adds one receipt GET to the gateway, and up to two
more when the receipt is not yet stored. The live receipt of 2026-11-01 was
1340 bytes. A non-stream response waits for the GET before it reaches the
client: one more round trip to the gateway, and 200 ms for each HTTP 404.
The latency on the live gateway is not measured yet.

The alternative is no receipt check: E2EE v2 responses then stay
confidential but not authenticated against a party on the TLS path
(see [relay and compatibility-route gaps](../../attestation_gaps/aci_gateway.md#relay-and-compatibility-route-gaps) of the
[ACI gateway gaps](../../attestation_gaps/aci_gateway.md)).

## Point of discussion: the bounded set of sessions

teep verifies a bounded set of sessions, and the pin narrows routing to
the upstreams of that set. The bound limits the load on the gateway:

- A Phala model CVM session is 276 KB; a Chutes bundle was 3.9 MB on
  2026-10-31 and 4.2 MB on 2026-11-01. On 2026-10-31 the 14 Chutes sessions
  of qwen/qwen3.8-27b shared 10 bundles, so verifying every session would
  fetch about 39 MB for each full verification.
- Under the 8 MiB limit, two 3.9 MB bundles fitted; at 4.2 MB, one bundle
  fits. On 2026-11-01 teep pinned the Phala model CVM session and the two
  Chutes sessions of one bundle.
- Each verified session adds a TDX quote whose Intel PCS collateral teep
  fetches: one full verification on 2026-11-01 made 16 PCS requests for its
  4 quotes.

The alternatives are to verify every session (about 39 MB per full
verification, and the most upstreams to route through) or only the Phala
model CVM sessions (276 KB, but the gateway refused that pin with HTTP 412
`session_not_accepted`, its error naming the Chutes model id, so requests
fail).

## TLS and E2EE

teep encrypts Phala Cloud chat requests with E2EE v2 of the gateway, the
secp256k1 suite, to the gateway E2EE key that the gateway quote binds
(`gateway_tee_reportdata_binding`, `aci_key_custody`). E2EE is enabled by
default. The field coverage and the fail-closed rules are in
[API support](../../api_support.md#phala-cloud-and-nanogpt-e2ee-v2-of-the-private-ai-gateway).
A model that answers with another attestation format, and the embeddings
endpoint, fail closed while E2EE is enabled.

Requests go over TLS 1.3 to the base URL host, with WebPKI and Certificate
Transparency enforced. Phala Cloud is a TLS-binding provider: the
authorization holds the report, the gateway E2EE key and the transport
identity (the base URL host and its keyset TLS key) together, and
inference connections are pinned to that key before any request bytes are
sent, with the pool rules of the
[transport reference](../../transport/README.md). The report is
service-scoped, so one authorization identity serves every model of the
host. E2EE v2 makes responses confidential; the receipt check
authenticates them (see [Receipts](#receipts)), and the TLS pin keeps a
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
session does not cover the model host.
The report carries no quote of the inference host, so its factors (the
`tee_*` factors, `compose_binding`, `event_log_integrity` and the `nvidia_*`
factors) fail and are allowed, also when the session audit made a check of
the same subject. The audit checks the MRTD and MRSEAM against a built-in
list, not `mrtd_allow` and `mrseam_allow`, and the REPORTDATA and GPU
evidence against the session nonce, not the client nonce. A user who
enforces one of these factors blocks every Phala Cloud model.
`aci_session_verified` and `aci_receipt_verified` are enforced.
`aci_receipt_verified` is a deferred skip, which does not block, when there
is no probe receipt to check: in `teep serve`, which checks the receipt of
every response instead, in `teep verify` when the report blocks inference
requests (teep sends no probe then), without an API key, with `--offline`
(an offline run sends no probe), for a model that the probe does not cover
(see [Known limitations](#known-limitations)), and after a probe whose
stream failed.

## Known limitations

- `teep verify` tests E2EE with one chat completion, called the probe. It
  sends no probe to the four Phala Cloud models whose output modality is not
  text, and it logs a warning. Those models are
  `black-forest-labs/flux.2-klein-4b`, `openai/whisper-large-v3`,
  `mistralai/voxtral-small-24b-2507` and `jaredpalmer/kev-4b`, listed in
  `unprobedKinds` in
  [`internal/provider/phalacloud/kinds.go`](../../../internal/provider/phalacloud/kinds.go).
  `e2ee_usable` (allowed to fail) and `aci_receipt_verified` (enforced) stay
  skipped and do not block. A model that is not in that table gets the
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
- E2EE v2 encrypts only message content in requests. Teep refuses
  [unsupported free text](../../api_support.md#phala-cloud-and-nanogpt-e2ee-v2-of-the-private-ai-gateway),
  including nonempty `messages[].reasoning` and `messages[].reasoning_content`.
  Teep also refuses responses with tool calls.
  Not encrypted: the top-level `model`, `messages[].name`, `stop`, `tool_choice` and the top-level `function_call` (which name a function), and the other request parameters, including provider-specific prompt fields, which pass in plaintext.
- A stream is relayed before teep checks its receipt. A failed or missing
  check is reported after delivery: it is logged and ends the authorization
  generation. It does not withdraw the content that the client has.
- teep does not check the request hash of a request with a value that
  serde_json can write in another form (see [Receipts](#receipts)).
- `teep verify --reverify` does not check the recorded receipt again. A
  recorded receipt failure stays a failure. A recorded pass becomes a
  deferred skip that quotes the recorded verdict, because a factor does not
  pass on a check that did not run, so a replayed report differs from the
  live one in that line and in the score. Checking the receipt again needs
  the restored request and the pinned sessions, which a capture does not
  hold yet.

## Test coverage

- `TestParseCanonical`, `TestParseCanonicalRefusesMalformedReports`,
  `TestStatementReportDataVerifier`, `TestBuildReportCanonicalBody` and
  `TestCheckServedKeysetDigest` in
  [canonical report tests](../../../internal/provider/aci/canonical_test.go)
  use the live report of 2026-10-30 from `tee.redpill.ai`.
- `TestAttester_FetchesCanonicalReport`, `TestAttester_TLSBindingFailures`,
  `TestAttester_RefusesPlainHTTP` and
  `TestParseAttestationResponse_RefusesOtherFormats` in
  [Phala Cloud tests](../../../internal/provider/phalacloud/phalacloud_test.go)
  check the TLS key binding of the attestation connection.
- `TestAuthorizedPhalaCloudACIv2` in
  [pinned Phala Cloud tests](../../../internal/proxy/authorized_phalacloud_test.go),
  `TestCheckAuthorizedKeyset` in
  [pinned keyset tests](../../../internal/proxy/authorized_keyset_test.go) and
  `TestAuthorizationValidatesPhalaCloudKey` in
  [authorization tests](../../../internal/proxy/authorization_internal_test.go)
  check E2EE v2 over the pinned pool and the keyset digest of its responses.
- `TestStandalonePhalaCloudProbe` in
  [standalone probe tests](../../../internal/verify/tls_probe_phalacloud_test.go)
  checks the pinned `teep verify` inference and its capture.
- `TestTestE2EE_ACIv2ServedKeysetDigest` in
  [verify keyset digest tests](../../../internal/verify/e2ee_keyset_digest_test.go).
- `TestFromConfigGatewayACIProviders` in
  [proxy gateway ACI/1 tests](../../../internal/proxy/gateway_aci_test.go)
  checks the gateway verifier and image policy of `teep serve`.
- `TestParseAttestationResponseACI` and `TestSupplyChainPolicyGatewayImages`
  in [Phala Cloud ACI/1 tests](../../../internal/provider/phalacloud/aci_test.go).
- `TestVerifyRun_PhalaCloudCanonical_Fixture` and
  `TestPhalaCloudCanonical_PinsDecideCustody` in
  [canonical report replay tests](../../../internal/integration/phalacloud_canonical_test.go)
  replay a live capture of 2026-12-10 from `tee.redpill.ai` (3.4 MB): the
  report, the sessions, and the pinned E2EE v2 test exchange with its
  `X-ACI-Keyset-Digest` and `X-Receipt-Id`.
  `TestVerifyRun_PhalaCloudRapid_Fixture` replays a live capture of
  2026-12-16 from `rapid.inference.phala.com` (3.4 MB), a dstack-0.6.7
  gateway on the Fast Ethereum KMS with an MRConfigID of version 3, and
  `TestVerifyGatewayTDX_RapidCapture` in
  [gateway compose tests](../../../internal/proxy/gateway_compose_internal_test.go)
  checks its compose binding in `teep serve`.
  `TestPhalaCloudRapid_PinsDecideCustody` refuses its custody chain when
  the Fast Ethereum root is listed only with the app id of another pair.
- `TestParseSessionFixtures`, `TestRebuildSession`,
  `TestParseSessionRejectsMalformedRecords` and
  `TestEvidencePartsRejectsMalformedBundles` in
  [session tests](../../../internal/provider/aci/session_test.go), and
  `TestPinSessions` and `TestPinSessionsRefuses` in
  [pin tests](../../../internal/provider/aci/pin_test.go).
- `TestSessionAuditPhalaModelCVM`, `TestDstack06ImagesFromRelease`,
  `TestDstack06Quotes`, `TestDstack06ImageRefuses`,
  `TestDstack06MRTDOnlyInModelCVMPolicy`,
  `TestComposeBindingV3Sessions`, `TestComposeBindingV3Refuses`,
  `TestComposeBindingV3RefusalIsBounded`,
  `TestModelCVMComposeBindingRefusesVersion`, `TestSessionAuditChutes` and
  `TestSessionAuditRefuses` in
  [session audit tests](../../../internal/provider/phalacloud/session_audit_test.go);
  `TestFetchSessionsSelectsBoundedBundles` and `TestSelectBundles` in
  [session fetch tests](../../../internal/provider/phalacloud/sessions_test.go).
- `TestMRConfigV3DocumentBytes`, `TestMRConfigV3DocumentMembers`,
  `TestMRConfigV3DocumentRefuses`, `TestVerifyGatewayComposeBinding`,
  `TestVerifyModelCVMComposeBindingRefusesDocumentWithoutGPUs` and
  `TestGatewayComposeBindingDetail` in
  [version 3 document tests](../../../internal/attestation/compose_v3_test.go).
- `TestVerifyGatewayTDX_MRConfigIDVersion3` in
  [verify gateway tests](../../../internal/verify/attest_test.go) and
  [gateway compose tests](../../../internal/proxy/gateway_compose_internal_test.go)
  checks the gateway compose binding of version 3 in `teep verify` and
  `teep serve`.
- `TestAuthorizedPhalaCloudRequiresPinnedSessions`, and the
  `sessions refused` case of `TestAuthorizedPhalaCloudACIv2`.
- `TestVerifyReceiptLive`, `TestVerifyReceiptRefuses`,
  `TestVerifyReceiptWithoutRequestHash` and
  `TestParseReceiptRefusesMalformed` in
  [receipt tests](../../../internal/provider/aci/receipt_test.go) check the
  live receipt of 2026-12-10 against the replayed capture.
  `TestRestoredRequestHashLive`, `TestRestoredForm`,
  `TestEncryptRequestRestoredHash` and
  `TestEncryptRequestRestoredHashNotReproducible` in
  [restored request tests](../../../internal/provider/aci/restored_test.go),
  and `TestFetchReceipt`, `TestFetchReceiptStopsAtDeadline` and
  `TestReceiptID` in
  [receipt fetch tests](../../../internal/provider/aci/receipt_fetch_test.go).
- The receipt cases of `TestAuthorizedPhalaCloudACIv2` check the proxy:
  a non-stream response held until its receipt verifies, which failures
  end the generation, a stream reset after `[DONE]` or after its first
  chunk, five endings that do not parse, a receipt for another model or
  another request, a 2xx status other than 200, a comment line then a
  reset, and a client that hangs up, whose deadline passes or
  whose connection breaks (the generation stays). `TestEndedByClient`
  checks who a relay failure names, teep's own deadline included,
  `TestTailHoldClientEnded` that a client end the handler sees first is
  drained as one the hold's watch sees first, and
  `TestVerifyReceiptChecksServiceStatementsFirst` the order of the receipt
  check. `TestStandalonePhalaCloudProbe` checks the receipt of the
  `teep verify` probe and its capture, the same two resets, a reset
  without a receipt id, a stream without `[DONE]` and a chunk that does
  not decrypt included, and
  `TestTestE2EE_ACIv2ServedKeysetDigest` the failure of a response of
  another keyset. `TestResponseHash` is in
  [response hash tests](../../../internal/provider/aci/response_hash_test.go).
- `TestE2EERoundTrip`, `TestE2EEResponseOfAnotherRequestFails` and
  `TestE2EERejectsRequest` in
  [E2EE v2 encryptor tests](../../../internal/provider/aci/e2ee_test.go)
  check the request against a separate gateway implementation
  ([`aciv2test`](../../../internal/e2ee/aciv2test/gateway.go)).
- `TestACIv2DecryptChunkFailsClosed` and `TestACIv2AADTestVectors` in
  [E2EE v2 session tests](../../../internal/e2ee/aciv2_test.go), the AAD
  against the gateway's byte-exact test vectors.
- `TestTestE2EE_ACIv2` in
  [verify E2EE v2 tests](../../../internal/verify/e2ee_aciv2_test.go) and
  `TestBuildUpstreamBodyACIv2RefusesOtherFormat` in
  [proxy E2EE v2 tests](../../../internal/proxy/aciv2_cache_test.go).
- A live E2EE v2 request on 2026-10-30 (`qwen/qwen3.8-27b`) passed
  `e2ee_usable`: 8 encrypted fields decrypted across 11 chunks.
