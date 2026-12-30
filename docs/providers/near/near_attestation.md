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
selection.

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
- Teep runs the full model verification on each report against the same
  gateway evidence. It checks that evidence once. Instances share Sigstore
  searches for required digests. Index and provenance lookups also depend
  on the repository.
  A factor passes only if it passes for every report.
  When teep merges multiple reports, it labels each failed or skipped
  factor with an ID from a report that did not pass it. A subsequent
  E2EE probe checks the route as a whole.
  For multiple reports, `instances` gives the
  report count and one ID per report in order, including repetitions.
  The proxy logs the same count as `model_reports`. This count does
  not establish the number of VMs or endpoints.
  Other metadata such as the compose hash comes from the first report.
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

The fetcher and parser accept up to 2 MiB for a NEAR Cloud response.
This accommodates eight model reports of about 230 KiB each plus the
gateway report. Each individual report and the entire NEAR Direct response
remain limited to 1 MiB. Model arrays can contain up to 256 entries. Each event
log and compose-manager action array is limited to 10,000 entries. Missing
required fields, null supported fields, duplicate object members (including
equivalent escaped names), and invalid field types are errors. These structural
errors cannot be permitted through `response_schema` allowances. Compose-manager
service arrays also reject null elements. The parser also keeps the
`compose_manager_attestation` member as served, and the compose-manager factors
decode those bytes again: an unknown member, which `response_schema` reports,
also fails `compose_manager_quote`, `compose_manager_tcb` and
`compose_manager_actions`.

The NearCloud `gateway_attestation.vpc` object is optional. When it is
present, its members are required and its unknown members are returned like
other unknown fields. Teep does not use its values in a factor or in the
report.

Typed nested decoders validate model reports, info, TCB information, event
entries, gateway evidence, and supported auxiliary objects before assigning
the decoded values. TCB information accepts an object or one JSON-string
encoding of that object. Gateway event logs require one JSON-string encoding
of an array. Duplicate-member checks also apply inside those decoded strings.
Additional encoding layers are rejected.

Unknown fields are returned with their paths for the caller's `response_schema`
policy. Low-level parsers do not log or deduplicate these diagnostics. A
member whose name differs from a supported member only in letter case is
refused: encoding/json would let it set the supported field, so the document
is ambiguous. Other unknown members are excluded before typed decoding. An
explicit schema allowance can
permit additions; it does not make them authenticated verification inputs.

Direct-report comparison includes the model identifier, signing algorithm,
public key, signing address, TLS fingerprint, nonce, quote, NVIDIA payload,
all supported info and TCB fields, and ordered event logs. Supported hex values
are decoded and compared in constant time. Other evidence strings retain their
exact content. Object member order and the supported TCB string encoding do
not change equality. Comparison does not verify quote signatures or authenticate
a public key; the [model-key binding check](../../../README_ADVANCED.md#near-ai-direct-tls-pinning)
remains required.

The gateway has its own signing-address scheme and TLS identity. Its evidence
is validated separately, not compared with a repeated model report. Auxiliary
OHTTP and compose-manager objects have their own typed schemas; their presence
does not authorize inference or replace the model and gateway checks. The
compose-manager object is also verified by its own factors, described next.
An optional per-model `ohttp_key_config` must be a string or null. If a model
has multiple instances, their decoded key configurations must agree.
An NVIDIA EAT can omit per-GPU nonces. Each nonce it supplies must match the
client nonce. Teep also checks the nonce in each signed GPU report.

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

`compose_manager_quote` and `compose_manager_tcb` are enforced.
`compose_manager_actions` is reported and is in the default `allow_fail` list
of `neardirect` and `nearcloud`, because most recorded logs fail it; see
[NEAR compose-manager deployments](../../attestation_gaps/near_compose_manager.md).
A configured `allow_fail` list without it enforces it. The rule has no list to maintain: a file at
any commit that GitHub serves and that pins its images passes as soon as it
is deployed. An
accepted file is not fetched again by the same proxy or `teep verify` run,
which keeps up to 4,096 accepted files and then forgets them all. The fetches
of one report stop after 30 seconds. Offline, or with GitHub unreachable, a
file not yet accepted fails, and
`--offline` allows the factor to fail. The check covers every deployment
the log reports, not only the one running: compose-manager runs every file
under one Compose project by default, the log does not record the project,
and anything it started in the TD had Docker access. Limits:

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

Teep checks the hash of the original compose bytes. The
[image parser](../../../internal/attestation/compose_images.go) then reads
one YAML document from `docker_compose_file`. It selects only
`services.*.image`. It rejects duplicate keys, external includes, builds,
inherited services, ambiguous references and more than 64 distinct
repository and digest pairs per document. A service can reference the
`x-cvm-logging` mapping for logging. Aliases cannot select images.
A tag alone cannot satisfy a digest requirement.

Teep keeps the repository and tier of every service. For each image
that requires provenance, `sigstore_verification` checks the digest in
Rekor. Services can share lookup bytes, but the policy for one repository
cannot satisfy the policy for another. Teep does not request diagnostic
records for images that require compose binding alone. Separate factors
check the provenance records that teep retrieved.
The [NEAR image provenance gap report](../../attestation_gaps/near_image_provenance.md)
describes the DeepSeek lookup failure. The separate teep publisher-verification
defect is tracked in [issue #164](https://github.com/13rac1/teep/issues/164).

A container image index lists platform manifests and can also contain build
attestation manifests. Even a single-platform build can produce an index.
NEAR's launcher build workflow signs the index digest,
and Rekor indexes the attestation under that digest. A compose can pin
either digest. Teep finds a Rekor entry only for the digest that the
attestation names, and Rekor has no lookup from a platform manifest to the
index that lists it.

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

Full authentication of the index needs its complete signed statement or
bundle: its signature, certificate trust and workflow identity, its subject
digest, and its transparency evidence. A Rekor search result alone is
insufficient. Teep checks the index's record to the same standard as a
directly pinned digest, so the
[publisher-verification defect](#teep-publisher-verification-defect) applies
to it as well. The lookup runs only when Rekor has no entry at all for the
pinned digest; if anyone logs an entry for it, teep evaluates that entry
directly and the signer factors fail. Only Docker Hub repositories with a namespace are looked up,
and only for images whose policy names a signer. The search costs one tag
listing per 100 tags, one anonymous token and one manifest pull per
candidate. More than 10 candidates fail the lookup before the first pull. A
registry or a Rekor that refuses or does not answer, for example with HTTP
429, ends the lookup; teep goes on to the next candidate only when the
registry has no such index or the index fails a check. When Rekor has
several entries for an index and refuses one, teep still reads the others,
and the index passes if one of them satisfies the policy. The HTTP client
sends a request up to three times when the connection fails or the server
answers with HTTP 5xx, so one lookup sends at most 30 manifest requests.
Docker Hub counts a manifest GET against its pull rate limit,
which for unauthenticated users is 100 pulls per 6 hours per IPv4 address
or IPv6 /64 subnet
([Docker Hub pull usage and limits](https://docs.docker.com/docker-hub/usage/pulls/),
read on 2026-12-15). A repository with more than 20 pages of tags fails the lookup.

Tags do not enumerate all stored indexes. A signed index can remain available
by digest after its last tag moves, disappears, or is copied as a platform
manifest. On 2026-11-12, Docker Hub still listed the example's signed index
under `prod-20260702-8e07c35`, while `prod`, `latest`, and
`staging-20260624-8e07c35` identified the child manifest. This establishes
current discoverability for that image, not a retention guarantee or a
history of tag pruning. NEAR's build workflow copies stamped staging tags
without `--all`; its launcher promotion workflow uses `--all` to retain the
index. See the gap report's
[source evidence and limits](../../attestation_gaps/near_image_provenance.md#finding-the-containing-index-through-registry-tags).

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

For retrieved records, teep checks Rekor log evidence and expected identity
metadata extracted from the certificate.
[Rekor verifies envelope signatures on submission](https://github.com/sigstore/rekor/blob/2c0ee5be82d2b88ddf94d456a6d92f35d20fa45f/pkg/types/dsse/v0.0.1/entry.go#L282-L300),
but its signed log record is not a substitute for the missing client checks.
The index lookup described above does not correct this defect: the Rekor
record of an index gets the same checks as the record of a pinned digest.
This can be corrected in teep by retrieving complete signed evidence,
validating certificate trust and signing-time eligibility, and verifying the
signature and subject digest. Rekor's record alone omits the payload needed
for that last step. Removing `NoDSSE` without implementing this pathway would
block the currently supported records. The code fix belongs to issue #164;
it is not a provider boot-measurement limitation or a consequence of the
DeepSeek image-reference change.

### Temporary default enforcement

To accommodate the two reported DeepSeek deployments, whose image digest has
no Rekor entry of its own and passes only through the index lookup above,
`sigstore_verification` is in `NeardirectDefaultAllowFail` and
`NearcloudDefaultAllowFail`. A failure of this factor alone does not block
requests. The exception applies to every model image for both providers
and to gateway images for NearCloud, including models such as the captured
GLM deployment that already pass the lookup. Its scope is broader than the
reported DeepSeek launcher mismatch.
A missing record still fails the signer checks for a component that
requires provenance.

`tee_measurement` is in `NeardirectDefaultAllowFail` and
`NearcloudDefaultAllowFail`, and `gateway_tee_measurement` is in
`NearcloudDefaultAllowFail`: NEAR does not publish authenticated MRSEAM/MRTD
reference measurements in-band, so when a model or gateway CVM runs a
measurement that is not in teep's compiled allowlist, teep reports the failure
and does not block requests until teep verifies allowlist updates without a
release (see [dstack boot-measurement gap](../../attestation_gaps/dstack_integrity.md)).

Both `serve` and `verify` fetch Rekor provenance only for digests whose
search succeeded. `build_transparency_log` and both signer checks
compare those records with the required images. A missing record
fails all three checks unless the image policy explicitly requires
compose binding alone. Teep reports when it omits diagnostic lookups. Allowing Sigstore failures
does not waive either signer check. A compose hash does not identify
the image publisher. The
[NEAR image provenance report](../../attestation_gaps/near_image_provenance.md#teep-status)
records this policy exposure separately from the existing signature limitation
and the [dstack boot-measurement gap](../../attestation_gaps/dstack_integrity.md).

## NearDirect backend selection

Each provider instance establishes one route per model. For the default NEAR
origins, it reads `/endpoints`, validates `/backends/count` for the canonical
model authority, and selects a random unsigned 64-bit index below the healthy
count. The resulting `model-iN.completions.near.ai` authority remains fixed for
the resolver's lifetime. An index identifies a routing name, not a permanent
physical machine. NEAR can map that name to another backend when its fleet changes.

| Configured HTTPS origin | Initial metadata | Route |
| --- | --- | --- |
| `api.near.ai` or `completions.near.ai`, including port 443 | Endpoint list and count | Selected indexed model authority |
| Canonical model name under `completions.near.ai` | Endpoint list must match the model; count required | Selected indexed model authority |
| Explicit `model-iN.completions.near.ai` | Endpoint list must match the canonical model; no count | Configured indexed authority |
| Any valid origin with a non-default port | None | Exact static authority |
| Other valid HTTPS origin | None | Exact static authority |

Indices use canonical decimal uint64 syntax. Invalid, overflowing, ambiguous,
or excessively long names are rejected. An explicit index need not be below
the current healthy count. Model identifiers must contain 1–256 bytes and no
C0 or DEL control characters. Metadata cannot authenticate the selected backend:
full evidence verification and the attested TLS handshake remain required.

Endpoint and count snapshots last five minutes and serve only initial route
selection. Established routes never refresh discovery, including after
metadata expiry, an outage, authorization eviction, or failed TLS authentication.
Each new full NearDirect verification owns a fresh attestation connection pool
and closes it after the fetch. If an index now reaches another TLS identity,
the failed handshake sends no inference bytes; the next request verifies the
new backend on the same route. Other model selections and authorizations remain
unchanged. See the [shared retry rules](../../transport/retries.md).

Endpoint membership is checked before a route slot is reserved, including during
cold discovery and refresh. Unknown models consume no selection slots.
Shared selection lasts at most 60 seconds; metadata operations last at most
30 seconds. Caller cancellation ends its wait without canceling other callers.
The resolver retains at most 4096 established or pending selections, 4096 count
records, and 16 active count fetches. Established routes are not evicted. Eligible
completed count records can be evicted; pending fetches and the one-second delay
after a metadata failure remain protected. Shutdown cancels and joins owned work.

Invalid or unknown models return HTTP 400. Metadata retrieval, validation, and
configured-model mismatches return 502. Capacity, protected failure delays, and
metadata expiry before publication return 503 with `Retry-After: 1`. Cancellation
and caller deadlines retain their existing HTTP classifications. These failures
do not authorize a different backend or plaintext inference.

Report requests read an established selection and cached authorization, or return
404. An explicit authority selects only that exact cached scope. Report reads do
not fetch metadata or update selection recency.

## Standalone inference and captures

The standalone verifier probes streaming chat only. It does not validate image,
embedding, rerank, score, or audio inference. A failed chat probe remains a failed
verification outcome, including for a model that supports only another endpoint,
except for the models in [models the probe does not cover](#models-the-probe-does-not-cover).
NEAR probes use the configured E2EE mode. Live proxy tests use online admission
in both modes; TLS-only tests add only the documented `e2ee_usable` allowance. As in `serve`, TLS-only configuration
requires `e2ee = false` and an explicit allowlist containing `e2ee_usable` in
addition to the provider defaults. A configured `allow_fail` list replaces the
default list; disabling
encryption alone does not waive an enforced E2EE factor. TLS-only probes create no encryption
session and record `tls_inference` separately from `e2ee_usable`. An unattempted,
nonfailed probe remains visible as an unenforced `Skip`. Attempted probes and recorded failures
remain enforced operational outcomes, outside `allow_fail`. Successful TLS-only
chat does not establish E2EE success or independently prove gateway backend-key
selection. Offline, missing-credential, and replay conditions do not start a live probe.

NEAR captures record the effective origin and E2EE boolean even when
inference is skipped. For NearDirect, the origin is its normalized configured origin. For NearCloud,
it is the fixed `https://cloud-api.near.ai` gateway; `base_url` does not select
attestation, inference, or capture routing. Replay rejects a change to the
effective origin or E2EE mode before verification.
NearDirect captures also record a typed discovered, explicit-index, or static route.
Replay validates the selected authority and exact index against the required captured
metadata, then verifies the recorded attestation peer and signed evidence at that
route. It performs no random selection or live inference. Missing selection metadata
requires a new capture; a manifest cannot substitute for authenticated evidence.

Regression coverage includes [selection tests](../../../internal/provider/neardirect/selection_test.go),
[metadata admission tests](../../../internal/provider/neardirect/metadata_capacity_test.go),
[fresh fetch tests](../../../internal/provider/neardirect/transport_binding_test.go),
[replay checks](../../../internal/verify/near_capture_test.go), and
[TLS-only probe tests](../../../internal/verify/tls_probe_test.go). The probe validates
every chunk and choice, including after valid text, while permitting null content,
usage-only chunks with an empty choices array, and provider extensions. Only
exactly named supported fields contribute to probe success; case-variant
extensions cannot overwrite supported values. An explicit
standalone attestation client factory is retained when the collateral client is omitted.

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

The skipped factor states that teep did not check it. It keeps its enforced
mark and counts as skipped in the score, and it does not block, as for a run
without a probe (offline or without an API key). Every other factor still
applies. The report and the dashboard show encryption as available, not as
used. A replay of a capture that holds a probe outcome keeps that outcome.

In `serve`, a real embeddings, reranking or image request confirms
`e2ee_usable` for the first three models, as for any other model. Nothing
confirms it for the other two: `serve` refuses audio transcription while E2EE
is on (NearCloud has no audio route), and NEAR documents no endpoint for
`openai/privacy-filter`. A model that is not in the list gets the chat
probe, so a new model of another kind fails `e2ee_usable` and is reported. The
list is `unprobedKinds` in
[`internal/provider/nearroute/kinds.go`](../../../internal/provider/nearroute/kinds.go).
The gap is recorded in
[NEAR Model Endpoints: No Endpoint in the Model List](../../attestation_gaps/near_model_endpoints.md).

## NearCloud model routing

NearCloud uses the fixed `cloud-api.near.ai` gateway authority. Attestation
requests select `provider=near`, with a fresh client nonce, Ed25519 signing,
and TLS binding. Teep does not select a gateway backend index or accept a
Chutes report as NEAR model evidence.

Every supported inference request carries exactly one `X-Model-Pub-Key` header:
the acquired authorization's 32-byte Ed25519 model key, encoded as 64 lowercase
hexadecimal characters. The stateless preparer replaces inbound hints. E2EE
requests use that same authorization for their fresh encryption session.
Authorization admission retains the immutable validated model key and its
X25519 conversion. Encryption and header preparation use that acquired value
without repeating conversion for each request. TLS-only preparation uses its
canonical encoding without creating an encryption session. Each encrypted
request still creates fresh ephemeral session material. Key validation does
not replace REPORTDATA authentication. Standalone admission retains the same
value across connection retries and validates new material after key rejection.
NearDirect does not send this gateway hint.

TLS-only NearCloud requests also require a valid model key and successful
REPORTDATA binding before authorization publication or standalone inference.
An allowance for the binding factor cannot authorize a substituted key. Retaining
the routing key does not enable encryption or establish E2EE success.

The header is a routing hint, not independent evidence of backend selection.
Gateway deployment settings and endpoint implementations can ignore it. Teep
does not claim non-chat backend affinity; E2EE responses must still authenticate.
The gateway remains the TLS peer, and its SPKI must match the reported fingerprint.
Attestation-authenticated gateway TLS also requires successful gateway REPORTDATA
binding; `gateway_tee_reportdata_binding` is separately allowed to fail by default.
A model-key replacement can reuse gateway connections whose transport identity
remains valid.

Only the exact documented chat HTTP 421 stale-key envelope invalidates the
used authorization generation in both modes. E2EE permits one retry with newly
acquired authorization and fresh session material; TLS-only returns the rejection
without replay. A replacement already published by another request remains
usable. See the [exact envelope and retry contract](../../transport/retries.md#nearcloud-stale-routing-key).

Generic image errors, including 404 and 500, do not establish key retirement or
rejection before inference. They cause no replay, authorization removal, or
cooldown. Ordinary malformed bodies, read failures, and cancellation retain
these rules; independent transport or response-authentication failures retain
their own invalidation contracts. If a retired image key produces only generic
errors, requests can fail until authorization is otherwise evicted or the
process restarts. There is no automatic image key-retirement recovery or
authorization TTL. The standalone chat probe does not validate image recovery.

Coverage includes [routing header tests](../../../internal/provider/nearcloud/preparer_test.go),
[admission tests](../../../internal/proxy/authorization_near_keys_test.go),
[stale-key tests](../../../internal/proxy/nearcloud_stale_key_test.go),
[image error tests](../../../internal/proxy/nearcloud_image_policy_test.go), and
signed capture replay in [verification tests](../../../internal/verify/near_capture_test.go).
