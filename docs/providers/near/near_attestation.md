# NEAR routing and attestation

## Attestation response parsing

TEE Proof (teep) selects the parser from the configured provider before decoding evidence.
A parsing failure blocks verification. Teep does not try another envelope or
select a valid subset of a malformed response.

| Provider | Required envelope |
| --- | --- |
| NearDirect | A complete flat model report and `all_attestations` containing exactly one copy of that report. Both reports must name a model and agree in every supported field. |
| NearCloud | `gateway_attestation` and a nonempty `model_attestations` array. Every entry must be structurally valid and name a model. Teep selects the entries with the requested name; else the entries of the one name that contains, or is contained in, the requested name; else the entries of the only name in the array. Any other array fails. Flat model fields and `all_attestations` are forbidden. Several entries of one name are [instances of one model](#nearcloud-model-instances). |

### NearCloud model instances

The gateway can list a model on several VMs. A VM can serve several
models or register [multiple proxies for one model](../../attestation_gaps/near_gateway_integrity.md#multiple-inference-proxies-on-one-cvm).
The same instance ID can therefore occur more than once within a model
or across models. Each report of a selected model must pass the enforced
checks, including reports that share an ID.

Teep checks each group of entries with the same model name before
selection. These rules also apply to [sealed Venice routes](../venice/venice_support.md#sealed-chat-through-near).

- If a name has multiple entries, each must have an `info.instance_id`.
  It must decode from hex to 1–32 bytes and match the payload of the
  entry's one RTMR3 dstack runtime `instance-id` event. The event log
  replay of `event_log_integrity` recomputes the digest from the payload.
  When that factor passes, the quote binds the ID. If policy allows
  the factor to fail, a failure leaves this binding unverified.
- All entries of the name must hold the same signing key, signing
  algorithm and `ohttp_key_config`. Different keys fail, because teep
  cannot tell which instance holds the key it encrypts to.
- A name with more than 8 entries fails. Each entry costs one quote, NVIDIA
  NRAS and Proof of Cloud check.
- Teep verifies every model report against the shared gateway evidence (checked
  once, sharing Sigstore searches across instances by repository and digest). A
  factor passes only when every report passes; failed or skipped factors label
  an instance ID from a failing report, while a subsequent E2EE probe checks
  the route as a whole.
- For multiple reports, `instances` lists the count and every report ID in
  order (including repetitions, logged as `model_reports`), which does not
  establish distinct VMs or endpoints. Other summary metadata (such as the
  compose hash) comes from the first report.
- The NRAS time window of the authorization is the intersection of the
  windows of all instances.

Teep cannot see a holder of the shared signing key that the gateway
does not list.

NearDirect reports one instance for each endpoint and does not change.

The attested model name is the provider's assertion. Teep verifies model
identity only through `measured_model_weights`, which NEAR does not
provide. A name that differs from the requested model does not fail
verification:

- When one name contains the other (for example `z-ai/glm-5.3-flash` for
  `z-ai/glm-5.3-flash-long`), teep logs both names at info level.
- When neither name contains the other, teep logs both names at warn level.
- In both cases the report names the attested model under its header, and
  states whether one name contains the other.

The fetcher and parser accept up to 2 MiB for a NEAR Cloud response (covering
up to 256 model entries plus the gateway report) and 1 MiB for an individual
report or NEAR Direct response. Event logs and compose-manager action arrays
are each bounded to 10,000 entries.

Missing required fields, null supported fields, duplicate object members
(including equivalent escaped names), null compose-manager service elements,
and invalid types fail closed regardless of `response_schema` allowances.
Unknown members inside `compose_manager_attestation` are reported under
`response_schema` and also fail `compose_manager_quote`, `compose_manager_tcb`,
and `compose_manager_actions`.

The NearCloud `gateway_attestation.vpc` object is optional; when present, its
members are required and unknown members are reported without being used in
factor evaluation.

Typed nested decoders validate model reports, info, TCB information (object or
single JSON-string encoding), gateway event logs (single JSON-string array
encoding), gateway evidence, and auxiliary objects while rejecting extra
encoding layers and duplicate members inside decoded strings.

Unknown fields are returned with their paths for the caller's `response_schema`
policy without logging inside low-level parsers. Case variants of supported
field names are refused as ambiguous; other unknown members are excluded before
typed decoding and never become authenticated verification inputs.

Direct-report comparison checks the model ID, signing algorithm, public key,
signing address, TLS fingerprint, nonce, quote, NVIDIA payload, info and TCB
fields, and ordered event logs (comparing hex fields in constant time while
ignoring object member order and TCB string encoding). Comparison does not
verify signatures or keys; the [model-key binding check](../../../README_ADVANCED.md#near-ai-direct-tls-pinning)
remains required.

Gateway evidence uses its own signing-address scheme and TLS identity and is
validated separately from model reports. Auxiliary OHTTP and compose-manager
objects have typed schemas and never authorize inference or replace model and
gateway checks.

Optional per-model `ohttp_key_config` must be a string or null, and decoded
values must agree across multiple instances of a model. NVIDIA EAT payloads may
omit per-GPU nonces, but any supplied nonce and every signed GPU report nonce
must match the client nonce.

Exact-name and null-field handling use the shared
[strict object decoder](../../../internal/jsonstrict/object.go). It re-encodes
objects only when unknown members must be removed. Independently callable
decoders retain duplicate-member checks, including decoded JSON strings.

The schemas are defined in [shared NEAR decoders](../../../internal/provider/nearparse/),
the [direct parser](../../../internal/provider/neardirect/parser.go), and the
[gateway parser](../../../internal/provider/nearcloud/parser.go). Protocol evidence
includes the current NEAR captures in
[integration testdata](../../../internal/integration/testdata/current/).
Captures describe the provider at capture time; replay cannot establish the
current deployed schema or a current TLS handshake.

Regression coverage includes the direct and cloud `parser_contract_test.go`
files, `TestNearSignedModelKeySubstitution`, and the provider signed-evidence
fixture suites. Transport requirements remain in the
[shared transport reference](../../transport/README.md).

## Compose-manager attestation

The compose that the model CVM's MRConfigID binds runs compose-manager, its
launcher, certbot and an OpenTelemetry collector. compose-manager then starts
the inference proxy (which holds the model key and decrypts E2EE) and the
model server from files of `nearai/cvm-compose-files`, after boot, so neither
is in RTMR3 or MRConfigID. Their only record is the
`compose_manager_attestation` member of each model entry: compose-manager's
action log and a second TDX quote, whose REPORTDATA is
`sha256(canonical actions) ‖ client nonce` (`canonicalize_actions` and
`attestation_binding` in nearai/compose-manager `src/main.rs`).

- `compose_manager_quote` verifies that quote (Intel chain, signature, debug
  off), requires the instance quote to pass the same three checks, requires
  MRTD, MRSEAM, MRSIGNERSEAM, MRCONFIGID, MROWNER, MROWNERCONFIG, RTMR0-3,
  TD_ATTRIBUTES, XFAM and TEE_TCB_SVN to equal the instance quote, and
  recomputes REPORTDATA from the served action list (JSON, keys sorted, no
  whitespace) and teep's nonce. RTMR3 carries the instance-id event, so the
  quote of another instance with a different instance id fails. teep
  requests no compose file before these checks pass.
- `compose_manager_tcb` checks its Intel PCS collateral; TCB must be UpToDate.
- `compose_manager_actions` reads the bound log and applies a rule to what it
  runs. Each `compose_up` or `compose_stage` names a file at a commit: the
  file that raw.githubusercontent.com serves at that commit under
  `nearai/cvm-compose-files` must hash to the logged `file_sha256`, and every
  service in it must run an image pinned by digest, with no `build`,
  `extends`, `include` or interpolation in `image`. Each
  `compose_manager_started` image must be `nearaidev/compose-manager` pinned
  by digest; the measured launcher only swaps to images signed by
  nearai/compose-manager workflows. `compose_down`, `docker_restart`,
  `docker_clean`, `docker_evict`, `launcher_restart`, `dstack_agent_*`,
  `kernel_algif_blacklist_*` and `env_override_set`/`unset` start nothing;
  any other action fails. A `file` must be a relative path of plain elements
  (letters, digits, `.`, `_`, `-`; no `.` or `..` element), a log may name at
  most 128 distinct files, and a compose file must hold exactly one YAML
  document.

`compose_manager_quote` and `compose_manager_tcb` are enforced;
`compose_manager_actions` is allowed to fail by default on `neardirect` and
`nearcloud` because most recorded logs fail it (see
[NEAR compose-manager deployments](../../attestation_gaps/near_compose_manager.md)).
Omitting it from `allow_fail` enforces it without requiring a static allowlist.

Accepted files cache per process up to 4,096 entries (clearing when full), and
fetches for one report time out after 30 seconds. Offline or unreachable GitHub
fetches fail uncached files (`--offline` allows the factor to fail). The check
covers every deployment in the log because compose-manager shares one Compose
project with Docker access. Limits:

- GitHub serves a commit of a fork of `nearai/cvm-compose-files` under the
  path of the repository. The fetch shows that the commit exists in the
  repository's fork network, not that it is on a branch of the repository or
  that NEAR published it.
- The rule reads `image`, `build`, `extends` and `include`. It does not read
  `command`, `entrypoint`, `volumes`, `privileged`, a `docker.sock` mount, or
  the repository of an image, so a pinned image does not name all the code
  that runs. See
  [NEAR compose-manager deployments](../../attestation_gaps/near_compose_manager.md).
- teep checks the log once, when it verifies the instance. An authorization
  has no expiry, so a deployment after that check is not seen until teep
  verifies the instance again.
- compose-manager prunes entries older than seven days unless they anchor a
  deployed record, so a log does not show everything the TD ever ran.
- Env values are not logged: neither a `compose_up` request's `env` nor
  `/admin/env` overrides (only their key names). They cannot change an image,
  but they reach `environment` and other interpolated fields.
- A file that builds its image in the CVM fails, even from main, because no
  digest names what runs.
- The rule assumes compose-manager is the only holder of dstack `GetQuote` in
  the TD. NEAR also exposes it to its privileged inference proxies and,
  through a GetQuote-only filter, to a third-party container; any of them can
  produce a log and a quote that bind as above.
- Equal measurements do not prove that the two quotes come from one TD. dstack
  derives the instance id in RTMR3 from `instance_id_seed`, which the host
  supplies in `.instance_info` when the CVM has a key provider
  (`dstack-util/src/system_setup.rs`). A host that gives two TDs of one
  compose the same seed gives them equal measurements.

## Supply chain: image index and platform manifest

The lookup mismatch was reported on 2026-11-11 for NEAR's
`deepseek-ai/DeepSeek-V4.1-Flash-1017` and
`deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated` deployments. The retained
`z-ai/glm-5.3-flash` captures use the earlier index pin and pass the same
lookup without the temporary exception. This is a change in the compose's image
reference; it is not evidence that every NEAR model or its entire attestation
response changed format.

| Deployment evidence | Launcher compose pin | Parent-index discovery needed? |
| --- | --- | --- |
| GLM-5.3-Flash, NearDirect and NearCloud captures of 2026-09-09 | Signed index `91fdff3c…` | No; the pinned digest can be looked up directly. |
| Both DeepSeek-V4.1-Flash-1017 models, reported on 2026-11-11 | Platform manifest `079a14b4…` | Yes; the publisher evidence names the containing index. |

The [gap report's scope and evidence](../../attestation_gaps/near_image_provenance.md#scope-and-evidence)
separates the reported DeepSeek deployments, retained GLM captures, and
provider-wide policy effects. Captures establish behavior at their recorded
dates, not the current state of every backend.

NEAR's [supply-chain policy](../../../internal/provider/neardirect/policy.go)
names the `build.yml` or `promote.yml` workflow of `nearai/compose-manager`
on `refs/heads/master` for `nearaidev/compose-manager-launcher`.

Teep checks the hash of the original compose bytes, then the
[image parser](../../../internal/attestation/compose_images.go) reads one YAML
document from `docker_compose_file` and extracts `services.*.image`. It rejects
duplicate keys, external includes, builds, inherited services, ambiguous
references, tag-only digests, and more than 64 distinct repository-digest pairs
(permitting `x-cvm-logging` anchors only for logging).

Teep records each service's repository and tier and queries Rekor under
`sigstore_verification` only for images whose policy requires provenance
(skipping diagnostic lookups for `ComposeBindingOnly` images). Shared lookup
bytes never let one repository's policy satisfy another. See the
[NEAR image provenance gap report](../../attestation_gaps/near_image_provenance.md)
and [issue #164](https://github.com/13rac1/teep/issues/164).

A container image index lists platform manifests and optional build-attestation
manifests. NEAR's launcher workflow signs the index digest, so Rekor indexes
the attestation under the index digest rather than the child platform manifest;
Rekor provides no reverse lookup from platform manifest to index.

Example, checked on 2026-11-11:

- `nearaidev/compose-manager-launcher@sha256:91fdff3cfa3543d72656b2368c7d8a0a83d95a0f1087378c897aa1537acdba56`
  is an OCI image index (Docker Hub). Its `linux/amd64` manifest is
  `sha256:079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085`.
- Rekor has two entries for the index digest. One of them is a DSSE
  attestation signed by
  `https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master`
  in [workflow run 28089759418](https://github.com/nearai/compose-manager/actions/runs/28089759418)
  of 2026-06-24. Rekor has no entry for the manifest digest.
- The investigation of `deepseek-ai/DeepSeek-V4.1-Flash-1017` and
  `deepseek-ai/DeepSeek-V4.1-Flash-1017-abliterated` reported this platform
  manifest pin on NearDirect. PR #191 also reports it in NearCloud model
  evidence. This does not establish a changed gateway image format.
- The `z-ai/glm-5.3-flash` captures of 2026-09-09 instead pinned index
  `91fdff3c…` directly. `TestNearIndexPinnedComposePassesEnforcedSigstore` verifies that a compose with
  this pin passes with `sigstore_verification` enforced.

The index, its manifest, and the Rekor entries of each digest:

```sh
crane manifest nearaidev/compose-manager-launcher@sha256:91fdff3cfa3543d72656b2368c7d8a0a83d95a0f1087378c897aa1537acdba56
curl -s -H 'Content-Type: application/json' \
  -d '{"hash":"sha256:91fdff3cfa3543d72656b2368c7d8a0a83d95a0f1087378c897aa1537acdba56"}' \
  https://rekor.sigstore.dev/api/v1/index/retrieve
curl -s -H 'Content-Type: application/json' \
  -d '{"hash":"sha256:079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085"}' \
  https://rekor.sigstore.dev/api/v1/index/retrieve
```

With the index pin in the GLM captures, teep queries Rekor directly for
the measured digest. For a platform manifest pin, such as the DeepSeek
launcher, the Rekor search finds nothing, and teep looks for a signed index
that lists the manifest ([`RegistryClient`](../../../internal/attestation/image_index.go)):

1. List the repository's tags from Docker Hub's tag listing, which reports the
   platform images of each tag, and take as candidates the tags whose digest
   differs from the manifest and whose images include it. The listing only
   selects candidates.
2. Fetch each candidate index from the registry by digest and require that its
   bytes hash to that digest, so the registry needs no trust.
3. Require the index to list the pinned digest as its only `linux/amd64`
   manifest. A `linux/amd64` manifest with a variant, such as `v3`, counts
   as a `linux/amd64` manifest. The attestation manifest that names the
   pinned digest in an annotation, with platform `unknown/unknown`, does not
   count.
4. Fetch the index's Rekor provenance and require it to satisfy the image's
   signer policy, the same check that a directly pinned digest gets.

`sigstore_verification` then passes and names the index, and the provenance
factors evaluate the index's record under the pinned digest. Any registry
error, a missing candidate, a failed membership check, or a record from
another signer fails the factor with the cause.

All index lookups of one verification share a limit of 20 seconds
(`indexLookupLimit`). A lookup that reaches it fails the factor. A slow
Docker Hub therefore does not use up the time of the checks that follow,
such as the Rekor provenance of the other images.

Full authentication of an index requires its signed statement or bundle,
certificate trust, workflow identity, subject digest, and transparency
evidence; the [publisher-verification defect](#teep-publisher-verification-defect)
applies to index records just as to direct pins. Index lookup runs only when
Rekor returns zero entries for the pinned digest and only for namespaced Docker
Hub repositories whose policy names a signer.

Lookup bounds and rate limits:

- **Candidate and tag caps:** Teep reads at most 20 tag pages (100 tags per
  page) and fails before the first pull if more than 10 candidate indexes
  match.
- **Retry and pull costs:** Each candidate takes one anonymous token and one
  manifest pull (at most three HTTP attempts on connection/5xx errors, capped at
  30 manifest requests per lookup), counting against Docker Hub's
  unauthenticated limit of 100 pulls per 6 hours per IPv4 address or IPv6 /64
  ([Docker Hub pull limits](https://docs.docker.com/docker-hub/usage/pulls/),
  read 2026-12-15).
- **Error handling:** Registry or Rekor refusals (such as HTTP 429) stop the
  lookup immediately; teep advances to the next candidate only when an index is
  absent or fails membership or policy checks, reading all Rekor entries for an
  index when one entry fails.

Tags do not enumerate all stored indexes, because a signed index can remain
addressable by digest after tags move or are replaced by platform manifests.
NEAR's build workflow copies stamped staging tags without `--all`, whereas its
promotion workflow uses `--all` to retain the index (see
[finding the containing index](../../attestation_gaps/near_image_provenance.md#finding-the-containing-index-through-registry-tags)).

Discovery failure must block an enforced image check. It does not prove the
image is malicious, and a missing tag does not make a forged signature valid.
A verified cache can reduce repeated discovery, but cannot supply evidence
that was never acquired. A stable parent-index hint can supply candidates
without being trusted, provided the verifier checks the complete chain.

### Teep publisher-verification defect

[Issue #164](https://github.com/13rac1/teep/issues/164) tracks a teep verification
defect: the Rekor path reads the claimed publisher identity from a certificate
without validating its chain to Fulcio, and does not independently verify the
signed statement's subject against the image digest. It affects the older GLM
captures too and is independent of the DeepSeek compose digest choice.

The NEAR policy uses this Rekor path for the launcher, compose-manager,
`nearaidev/compose-manager-otelcol`, and keyless OpenTelemetry Collector
Contrib releases. The model rules also apply to Venice dstack model
evidence. The Collector Contrib rule retains the pinned signing key for
static-key entries.

These rules set `NoDSSE: true`. The captured [Rekor DSSE records](https://github.com/sigstore/rekor/blob/2c0ee5be82d2b88ddf94d456a6d92f35d20fa45f/pkg/types/dsse/README.md)
contain `spec.signatures`,
`payloadHash` and `envelopeHash`; they omit the full signed payload.
Teep's `verifyDSSESignature` expects a complete envelope at
`spec.content.envelope`, so it cannot verify these signatures through that
path. `NoDSSE` ignores signature errors generally, including errors caused
by incomplete records and invalid signatures.

For retrieved records, teep checks Rekor log evidence and certificate identity
metadata. While [Rekor checks envelope signatures on submission](https://github.com/sigstore/rekor/blob/2c0ee5be82d2b88ddf94d456a6d92f35d20fa45f/pkg/types/dsse/v0.0.1/entry.go#L282-L300),
its log record does not replace client-side Fulcio chain and subject-digest
verification (for either direct pins or containing indexes).

Closing [issue #164](https://github.com/13rac1/teep/issues/164) requires
fetching complete signed bundles, verifying the Fulcio chain and signing-time
validity, and checking the signature and subject digest before removing
`NoDSSE`.

### Temporary default enforcement

To accommodate the DeepSeek launcher manifest pin, `sigstore_verification` is
currently in `NeardirectDefaultAllowFail` and `NearcloudDefaultAllowFail`. This
exception applies across all NEAR model images (and NearCloud gateway images),
not only the DeepSeek launcher, while a missing record still fails the enforced
signer checks for components requiring provenance.

`tee_measurement` is in `NeardirectDefaultAllowFail` and
`NearcloudDefaultAllowFail`, and `gateway_tee_measurement` is in
`NearcloudDefaultAllowFail`: NEAR does not publish authenticated MRSEAM/MRTD
reference measurements in-band, so when a model or gateway CVM runs a
measurement that is not in teep's compiled allowlist, teep reports the failure
and does not block requests until teep verifies allowlist updates without a
release (see [dstack boot-measurement gap](../../attestation_gaps/dstack_integrity.md)).

Both `serve` and `verify` fetch Rekor provenance only for digests whose search
succeeded, and `build_transparency_log` plus both signer factors fail any
missing record unless the policy is `ComposeBindingOnly`. Allowing
`sigstore_verification` to fail never waives signer checks or treats a compose
hash as publisher proof (see [NEAR image provenance](../../attestation_gaps/near_image_provenance.md#teep-status)).

## NearDirect backend selection

Each provider instance selects one fixed `model-iN.completions.near.ai`
authority per model by reading `/endpoints`, validating `/backends/count`, and
picking a random uint64 index below the healthy count. That index is a routing
name rather than a permanent physical machine, so NEAR can remap it when its
fleet changes.

| Configured HTTPS origin | Initial metadata | Route |
| --- | --- | --- |
| `api.near.ai` or `completions.near.ai`, including port 443 | Endpoint list and count | Selected indexed model authority |
| Canonical model name under `completions.near.ai` | Endpoint list must match the model; count required | Selected indexed model authority |
| Explicit `model-iN.completions.near.ai` | Endpoint list must match the canonical model; no count | Configured indexed authority |
| Any valid origin with a non-default port | None | Exact static authority |
| Other valid HTTPS origin | None | Exact static authority |

Indices use canonical decimal uint64 syntax (explicit indexes need not be below
the current healthy count), and model IDs must be 1–256 bytes with no C0 or DEL
control characters. Metadata never authenticates a backend: full attestation
and the SPKI-pinned TLS handshake remain required.

Endpoint and count snapshots expire after 5 minutes and apply only to initial
route selection; established routes never refresh discovery after expiry,
outages, eviction, or TLS mismatches. Each full NearDirect verification owns a
fresh attestation pool and closes it after fetching, so a remapped index fails
without sending inference bytes and re-verifies on the same route without
affecting other models (see [retry contracts](../../transport/retries.md)).

Endpoint membership is verified before reserving a selection slot (unknown
models consume no slots). Shared selection runs up to 60 seconds, metadata
calls up to 30 seconds, and caller cancellation never cancels shared work. The
resolver retains up to 4,096 selections, 4,096 count records, and 16 active
count fetches; established routes are never evicted, whereas idle completed
count records can be evicted while pending fetches and failure delays stay
protected.

Invalid or unknown models return HTTP 400, metadata errors return HTTP 502, and
capacity or failure delays return HTTP 503 with `Retry-After: 1`. None of these
failures authorize an alternate backend or plaintext fallback.

Report requests read an established selection and cached authorization, or return
404. An explicit authority selects only that exact cached scope. Report reads do
not fetch metadata or update selection recency.

## Standalone inference and captures

The standalone verifier probes streaming chat only (skipping the five non-chat
models in [models the probe does not cover](#models-the-probe-does-not-cover)).
Probes use the configured E2EE mode; offline mode, missing credentials, and
capture replay skip live probes.

TLS-only configuration requires `e2ee = false` plus `e2ee_usable` in an
explicit `allow_fail` list alongside the provider defaults. TLS-only probes
create no encryption session and record an operational `tls_inference` outcome
outside `allow_fail` (passing TLS-only chat never proves E2EE success or
gateway backend-key affinity).

For [NearCloud sealed chat](../../api_support.md#nearcloud-sealed-chat),
`verify` sends a streaming v4 probe, records `near_v4: true` in
`manifest.json` during `--capture`, and validates on `--reverify` that the
captured protocol, `e2ee = true` setting, absence of TLS-only outcomes, and
`ed25519` key type match the configured route.

Other NEAR captures record the effective origin (`cloud-api.near.ai` for
NearCloud, normalized configured origin for NearDirect), the `e2ee` boolean,
and (for NearDirect) the typed route and exact index. Replay fails closed if
the configured origin or E2EE mode disagrees, and verifies recorded peer SPKI
and signed evidence at that route without random selection or live inference.

Regression coverage lives in
[selection tests](../../../internal/provider/neardirect/selection_test.go),
[metadata admission tests](../../../internal/provider/neardirect/metadata_capacity_test.go),
[fresh fetch tests](../../../internal/provider/neardirect/transport_binding_test.go),
[replay checks](../../../internal/verify/near_capture_test.go), and
[TLS-only probe tests](../../../internal/verify/tls_probe_test.go). The probe
validates every chunk and choice strictly under exact field names while
retaining explicit client factories when collateral clients are omitted.

### Models the probe does not cover

The chat probe is a malformed request for a model that serves another endpoint,
and NEAR refuses it. On 2026-11-14 NEAR answered the chat probe of these models
with HTTP 400 (NearCloud) or 404 (NearDirect), and FLUX.2 with 502 or 500. For
each of them, with E2EE on, `teep verify` sends no probe and logs a warning.
`e2ee_usable` stays skipped, enforced and not probed, with the detail "not
probed: the model serves <kind>; the verify probe sends a chat completion":

| Model | Kind |
| --- | --- |
| `black-forest-labs/FLUX.2-klein-4B` | image generation |
| `Qwen/Qwen3-Embedding-0.6B` | embeddings |
| `Qwen/Qwen3-Reranker-0.6B` | reranking |
| `openai/whisper-large-v3` | audio transcription |
| `openai/privacy-filter` | an endpoint other than chat completions (unknown) |

The skipped factor keeps its enforced label without blocking (matching offline
or unauthenticated runs), while every other factor still applies and capture
replay preserves any recorded probe outcome.

In `serve`, live embeddings, reranking, or image requests confirm `e2ee_usable`
for the first three models; the remaining two cannot confirm it while E2EE is
enabled because audio is refused and `openai/privacy-filter` has no documented
endpoint. Unlisted non-chat models receive the chat probe and fail
`e2ee_usable` (see `unprobedKinds` in
[`internal/provider/nearroute/kinds.go`](../../../internal/provider/nearroute/kinds.go)
and [NEAR model endpoints](../../attestation_gaps/near_model_endpoints.md)).

## NearCloud model routing

NearCloud uses the fixed `cloud-api.near.ai` gateway authority. Attestation
requests select `provider=near`, with a fresh client nonce, Ed25519 signing,
and TLS binding. Teep does not select a gateway backend index or accept a
Chutes report as NEAR model evidence.

Every NearCloud request carries one `X-Model-Pub-Key` header holding the
authorization's 32-byte Ed25519 model key as 64 lowercase hex digits (the
preparer overwrites inbound hints; NearDirect never sends this header).
Authorization admission caches the validated model key and X25519 conversion so
each encrypted request builds a fresh ephemeral session without re-converting,
while TLS-only requests send the canonical hex key without creating a session.

TLS-only NearCloud requests also require a valid model key and successful
`REPORTDATA` binding before publication or standalone inference. An allowance
for the binding factor never authorizes a substituted key, and retaining the
routing key does not establish E2EE success.

`X-Model-Pub-Key` is a routing hint rather than independent proof of backend
selection, and gateway settings can ignore it. The gateway remains the attested
TLS peer (its SPKI must match the reported fingerprint and its `REPORTDATA`
binding must pass for TLS authentication, even though
`gateway_tee_reportdata_binding` is allowed to fail by default). Model-key
replacement can reuse gateway connections whose TLS identity stays valid.

Only the exact documented chat HTTP 421 stale-key envelope invalidates the
used authorization generation in both modes. E2EE permits one retry with newly
acquired authorization and fresh session material; TLS-only returns the rejection
without replay. A replacement already published by another request remains
usable. See the [exact envelope and retry contract](../../transport/retries.md#nearcloud-stale-routing-key).

Generic image HTTP 404 or 500 errors, malformed bodies, read failures, and
cancellation do not trigger replay, authorization invalidation, or cooldowns.
If a retired image key returns only generic errors, requests fail until the
authorization is evicted or teep restarts, because there is no automatic image
key-retirement recovery or TTL.

Coverage includes [routing header tests](../../../internal/provider/nearcloud/preparer_test.go),
[admission tests](../../../internal/proxy/authorization_near_keys_test.go),
[stale-key tests](../../../internal/proxy/nearcloud_stale_key_test.go),
[image error tests](../../../internal/proxy/nearcloud_image_policy_test.go), and
signed capture replay in [verification tests](../../../internal/verify/near_capture_test.go).
