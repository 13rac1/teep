# NEAR Image Provenance: Platform Digest Discovery Gap

NEAR and Venice model deployments that run NEAR's launcher image do not provide
a reliable way for clients to find NEAR's signed build records for that image.
Clients must either block requests when those records cannot be found or accept
an unverified launcher image, which can expose customer data to unapproved
container code.

## The Problem

NEAR signs and logs a multi-architecture container image index for its launcher
image, but affected deployments pin a platform-specific child manifest digest
in their Docker Compose configuration instead of that signed index digest.
Because neither the transparency log nor the container registry maps a child
manifest back to its signed parent index, a client must search mutable registry
tags to find a matching index. Normal publishing or rollback workflows can move
or overwrite those tags with platform-specific images, and registry outages or
rate limits can block tag searches, leaving clients unable to verify that
NEAR's approved build workflow produced the running launcher code.

Even when build-record discovery fails, a client that runs all other available
checks still verifies hardware attestation, encrypted transport, and that the
confidential machine runs the exact container digest recorded in its measured
configuration. Those checks do not establish who built that container image, so
the client must either block requests to a legitimate deployment or allow
traffic to container code whose origin it cannot verify. This limitation comes
from how the deployment identifies the image and applies to any independent
verifier.

## Impact

Each gap below identifies what is exposed, who can exploit it, how the attack
works, what limits the attack today, and where current controls fall short.

### Security: accepting a Docker image without authenticating its build

- **Exposure:** Customer data and credentials accessible to the launcher
  container can be read or modified by unapproved container code.
- **Attacker:** A malicious operator or an attacker who can replace a deployed
  Docker image.
- **Attack:** Deploy a launcher image without verifiable evidence that NEAR's
  approved GitHub Actions workflow built it, targeting clients that allow
  requests when signed build records cannot be found.
- **Current controls:** Hardware attestation and encrypted transport verify the
  confidential machine and its measured container digest; clients that enforce
  build-record verification block requests when no verified record is found.
- **Control gap:**
  - Machine authentication, encrypted connections, and measured image digests
    do not establish who built the container image.
  - Because the deployed digest has no direct signed record, clients cannot
    distinguish a legitimate NEAR launcher image from an unapproved image from
    the deployed digest alone.
  - Clients that relax build-record checks to keep service running accept
    unverified container code.

### Availability: preventing clients from finding NEAR's signed build record

- **Exposure:** Clients that enforce build-record verification cannot
  authenticate legitimate launcher deployments and block inference requests.
- **Attacker:** An attacker who can disrupt container registry access or modify
  registry tags.
- **Attack:** Block registry tag queries, exhaust rate limits, or overwrite
  tags so clients cannot locate the signed image index that contains the
  deployed launcher manifest.
- **Current controls:** Clients that have already discovered and verified the
  parent index and its signed build record can reuse that cached result without
  repeating registry tag discovery.
- **Control gap:** Cached results cannot supply records that a client has never
  obtained, and no authenticated in-band or direct lookup path links the
  deployed manifest digest to its signed parent index.

### Operational Impact

- Routine image publishing, rollbacks that overwrite tags with
  platform-specific manifests, registry outages, and registry rate limits can
  break tag-based index discovery without an attacker, even while NEAR's signed
  build record remains available in Sigstore.
- Clients that require verified build provenance face unexpected service
  interruptions during these events, pressuring operators to relax provenance
  enforcement.

---

## Technical Background

### Digests, manifests, and indexes

Every image reference examined here ends in a SHA-256 content hash, or digest,
for example `nearaidev/compose-manager-launcher@sha256:91fdff3c…`. A digest
identifies the exact bytes of one registry object, so a compose pin fixes the
image content. The named object has one of two forms:

- A **manifest** describes how to assemble the image for one platform.
- An **index** lists manifests, one descriptor per platform, and can also
  list build-attestation manifests.

A build that records build attestations produces an index even when it builds
one platform. The index and each manifest it lists have different digests. A
signature or attestation names exactly one digest, so a record naming the
index says nothing about a child manifest unless the verifier also fetches
the index bytes and checks that the child is a member.

### What NEAR signs

NEAR builds `nearaidev/compose-manager-launcher` in the `launcher-image` job
of the [`build.yml` GitHub Actions workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/build.yml)
in `nearai/compose-manager`. The job builds the `launcher/` directory for
`linux/amd64` and pushes it to Docker Hub:

```yaml
- name: Build and push launcher image
  id: build
  uses: docker/build-push-action@v6
  with:
    context: ./launcher
    push: true
    tags: ${{ env.LAUNCHER_IMAGE_REFERENCE }}
    platforms: linux/amd64
```

The registry object that this push creates is an OCI image index with two
members: the `linux/amd64` manifest and an `unknown/unknown`
build-attestation manifest. For the launcher builds examined here,
`steps.build.outputs.digest` identifies that index. The same job records
exactly that digest in Sigstore:

```yaml
- name: Sign launcher image with cosign (keyless)
  run: |
    cosign sign --yes "${{ env.REGISTRY }}/${{ env.LAUNCHER_IMAGE_REPOSITORY }}@${{ steps.build.outputs.digest }}"

- name: Generate artifact attestation
  uses: actions/attest-build-provenance@v3
  with:
    subject-name: ${{ env.REGISTRY }}/${{ env.LAUNCHER_IMAGE_REPOSITORY }}
    subject-digest: ${{ steps.build.outputs.digest }}
    push-to-registry: true
```

NEAR's signed records for this image therefore name the index digest. For
builds on `master`, the GitHub Actions signing identity is
`https://github.com/nearai/compose-manager/.github/workflows/build.yml@refs/heads/master`.
Rekor's digest search, `POST /api/v1/index/retrieve`, finds records for a
digest directly when that digest is a record's subject.

### Which digest the deployment names

The deployment's attested Docker Compose file supplies the digest that a
client must authenticate. The affected deployments captured on 2026-11-14 pin
the `linux/amd64` child manifest of the launcher build rather than the signed
OCI image index:

```yaml
compose-manager-launcher:
  image: nearaidev/compose-manager-launcher@sha256:079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085
```

```text
nearaidev/compose-manager-launcher@sha256:91fdff3c…   OCI image index; NEAR's CI signs and logs this digest
├── sha256:079a14b4…   linux/amd64 manifest; the 2026-11-14 composes pin this digest
└── sha256:c3e4bbb1…   unknown/unknown build-attestation manifest
```

While the compose pins
`nearaidev/compose-manager-launcher@sha256:079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085`,
NEAR's workflow logged
`sha256:91fdff3cfa3543d72656b2368c7d8a0a83d95a0f1087378c897aa1537acdba56`.
The [provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)
lists both complete digests and commands for inspecting them. This is the
whole gap: the compose names the manifest, NEAR's records name the index that
lists it, and nothing connects the two. Pinning the index digest allows a
direct Rekor search because that digest is the record subject; searching Rekor
for the pinned manifest digest returns no records (checked on 2026-11-12). A
client that finds a containing index must then check the index hash and exact
manifest membership before NEAR's signed record for that index applies to the
pinned manifest.

### Why discovery depends on tags

Rekor is searchable only by record subject digest, and an OCI registry offers
no lookup from a manifest to the indexes that list it. Registry tags are the
only public source of candidate indexes. A tag is a mutable name for a
manifest or index, and the
[OCI distribution specification](https://github.com/opencontainers/distribution-spec/blob/97274622c11112caa21efb8c52acca3c6b8fa7f1/spec.md#definitions)
permits a manifest to have no tags, so a tag list cannot enumerate every
index that contains a given platform manifest. The detailed analysis below
records what the current tags show for this image and how NEAR's publishing
workflows move them.

---

## Detailed Gap Analysis

### Scope and evidence

The lookup failure starts in the compose's launcher image reference, not in the
attestation response schema or the Rekor record format.

| Evidence | Launcher digest named by compose | Rekor lookup for the pinned digest |
| --- | --- | --- |
| All 12 NearCloud and all 12 NearDirect model composes (2026-11-14) | Platform manifest `079a14b4…` | No records; a verifier must first find the containing signed index `91fdff3c…`. |
| NearDirect and NearCloud `qwen/qwen3.8-27b` captures (2026-11-13) | Platform manifest `079a14b4…` | No records; NearCloud mismatch is in model-tier evidence, not the gateway image format. |
| Venice dstack captures (2026-11-13 and 2026-11-14) | Platform manifest `079a14b4…` | No records; same launcher manifest mismatch. |

These observations describe the backends that answered on the dates given,
not every backend in the NEAR or Venice fleets.

### Finding the containing index through registry tags

The [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)
records the affected digests: the compose pins launcher manifest `079a14b4…`,
while the build provenance names containing index `91fdff3c…`. Searching
Rekor for the pinned digest returns no entries; pinning the index digest
instead permits a direct lookup of the measured digest.

The registry's tags are the only public candidates for a containing index.
On 2026-11-12, the [Docker Hub tag listing](https://hub.docker.com/v2/repositories/nearaidev/compose-manager-launcher/tags?page_size=100)
contained 38 tags. The tags pointing into the affected build were:

| Tag | Digest it names |
| --- | --- |
| `prod-20260702-8e07c35` | Signed index `91fdff3c…` |
| `prod`, `latest`, `prod-rollback-20260925-213344-from-20260702-8e07c35`, `staging-20260624-8e07c35` | Child manifest `079a14b4…` |

The affected production image was therefore discoverable through the tag list
at that time. This observation does not establish tag retention guarantees,
a history of pruning, or the frequency of discovery failures.

NEAR's publishing workflows explain the split in that table. The
[build workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/build.yml)
signs the launcher build's output digest, then copies a stamped staging tag
without `--all`:

```yaml
- name: Push immutable launcher staging tag
  if: env.ALSO_TAG_LAUNCHER_STAGING_STAMP == 'true'
  run: |
    STAGING_STAMPED_REF="${{ env.REGISTRY }}/${{ env.LAUNCHER_IMAGE_REPOSITORY }}:staging-${STAMP}-${SHORT_SHA}"
    skopeo copy "docker://${{ env.REGISTRY }}/${{ env.LAUNCHER_IMAGE_REPOSITORY }}@${{ steps.build.outputs.digest }}" "docker://${STAGING_STAMPED_REF}"
```

[Skopeo's copy documentation](https://github.com/containers/skopeo/blob/8360e9e41548eee4bd1e41d231955ba85529e303/docs/skopeo-copy.1.md#options)
states that a copy without `--all` copies only the image for the current
platform. Each stamped staging tag therefore names the `linux/amd64` child
manifest, and no stamped staging tag names the signed index.

The [launcher promotion workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/promote.yml)
copies the launcher with `--all` and then confirms that `prod`, its stamped
tag, and `latest` resolve to the promoted digest:

```yaml
# --all copies the full OCI manifest index (not just the current platform),
# so :prod resolves to the same multi-arch index digest as :staging.
skopeo copy --all "docker://${LAUNCHER_IMAGE}@${LAUNCHER_DIGEST}" "docker://${LAUNCHER_IMAGE}:prod"
skopeo copy --all "docker://${LAUNCHER_IMAGE}@${LAUNCHER_DIGEST}" "docker://${LAUNCHER_IMAGE}:${LAUNCHER_PROD_STAMPED_TAG}"
skopeo copy --all "docker://${LAUNCHER_IMAGE}@${LAUNCHER_DIGEST}" "docker://${LAUNCHER_IMAGE}:latest"
```

A stamped production tag can therefore name the signed index, and
`prod-20260702-8e07c35` does.

The [rollback workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/rollback.yml#L151-L153)
copies the rollback target to `prod`, `latest` and a `prod-rollback-…` audit
tag without `--all`:

```yaml
skopeo copy "docker://${image}@${digest}" "docker://${image}:prod"
skopeo copy "docker://${image}@${digest}" "docker://${image}:latest"
skopeo copy "docker://${image}@${digest}" "docker://${image}:${{ steps.resolve.outputs.audit_tag }}"
```

Each of these tags therefore names a platform manifest, not the signed index.
Observed on 2026-11-12, Docker Hub showed `prod`, `latest` and
`prod-rollback-20260925-213344-from-20260702-8e07c35` last updated on
2026-09-25 between 21:33 and 21:34 UTC, each naming `079a14b4…`. NEAR's
build, promotion and rollback workflows explain the split in the tag table.
None of the three workflows guarantees that a tag names the signed index of a
deployed manifest when a client searches.

Candidate searches add registry requests, pagination and rate-limit exposure.
A bounded search can stop before it finds a valid parent. A complete search
can still fail when no current tag names that parent, even while the parent
stays available by digest. Neither outcome proves the image is malicious.
An untrusted registry can withhold candidates; it cannot make a false
candidate pass the index hash check, the exact membership check, and NEAR's
signature check.

---

## Remediation

### Publish signed records for the digest in Docker Compose

NEAR can sign the platform manifest that its composes pin, or pin the
signed index in the measured compose. Venice can pin the signed index
in its dstack composes. Either choice removes reverse discovery.
Alternatively, publish a stable parent-index hint with the deployment evidence
and retain the index by digest. The hint need not be trusted if the client
checks the index hash, exact child membership and the index digest named in
NEAR's signed build record. Retaining tags helps clients find the index;
verifying NEAR's signature authenticates the build.

A rollback that copies with `--all`, as the promotion workflow does, keeps
`prod` and `latest` on the signed index.

### Bound discovery and preserve enforcement

A verifier that implements tag-based index discovery should bound pagination,
candidate counts, response sizes, and verification time. It should coalesce
concurrent retrievals and reuse verified evidence under the applicable policy.
A cache cannot recover evidence that was never acquired. Missing evidence or an
exhausted search must fail an enforced check; the verifier must not convert it
into successful publisher verification.

Teep bounds its index lookup in this way, and a failed lookup fails
`sigstore_verification`. It does not reuse a result between verifications.
The [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)
gives the limits.

Missing discovery evidence must remain visible as a failed check until it is
resolved. Making NEAR's signed image records discoverable does not close the
separate [dstack boot-measurement gap](dstack_integrity.md).

---

## References

- **Provider behavior:** [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest), [Docker Hub tags](https://hub.docker.com/v2/repositories/nearaidev/compose-manager-launcher/tags?page_size=100), [build workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/build.yml), [promotion workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/promote.yml), [rollback workflow](https://github.com/nearai/compose-manager/blob/bf97be3eb430e78898622c765a37e22fd40b2d22/.github/workflows/rollback.yml).
- **Formats and tools:** [OCI distribution definitions](https://github.com/opencontainers/distribution-spec/blob/97274622c11112caa21efb8c52acca3c6b8fa7f1/spec.md#definitions), [Skopeo copy options](https://github.com/containers/skopeo/blob/8360e9e41548eee4bd1e41d231955ba85529e303/docs/skopeo-copy.1.md#options).
- **Related gap:** [Dstack integrity](dstack_integrity.md).

---

## Teep Status

[PR #261](https://github.com/13rac1/teep/pull/261) connects a pinned
platform manifest to an OCI index. Both [serve](../../internal/proxy/proxy.go)
and [verify](../../internal/verify/attest.go) use the [shared resolver](../../internal/attestation/instances.go).
This establishes which index contains the pinned manifest. It cannot
by itself establish who signed that index.

The [Rekor client](../../internal/attestation/rekor.go) checks inclusion
against a supplied root without authenticating the signed checkpoint
([#167](https://github.com/13rac1/teep/issues/167)). It reads identity
claims without verifying the certificate chain to a trusted Fulcio root
([#164](https://github.com/13rac1/teep/issues/164)). For a repository
without a signer rule, the order of the returned entries can affect
which identity teep evaluates ([#277](https://github.com/13rac1/teep/issues/277)).
The [build transparency check](../../internal/attestation/report.go)
can accept a GitHub Actions issuer for an unlisted image without establishing
which repository authorized that workflow. Separate signer factors can
still fail. The checkpoint and chain gaps affect both direct and index
lookups.
A matching digest alone cannot establish an authorized publisher.

- **Current policy and resolver status:** Teep reports `sigstore_verification`
  failures as allowed by default for both NEAR providers and for Venice dstack.
  Teep uses Docker Hub tags to find an index that lists the platform
  manifest and meets the repository policy, as the [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)
  describes. A deployment whose index no tag names still fails, as the
  analysis above describes. Implementation and test files:
  [NEAR policy](../../internal/provider/neardirect/policy.go),
  [Rekor client](../../internal/attestation/rekor.go),
  [index resolver](../../internal/attestation/image_index.go),
  [factor evaluation](../../internal/attestation/report.go),
  [verify retrieval](../../internal/verify/attest.go),
  [proxy retrieval](../../internal/proxy/proxy.go),
  [index resolver tests](../../internal/attestation/image_index_test.go),
  [index pin lookup](../../internal/attestation/sigstore_index_pin_test.go),
  [current NEAR fixtures](../../internal/integration/testdata/current/), and
  [capture replay tests](../../internal/verify/near_capture_test.go).
- **Observed results (`2026-11-13`, `2026-11-14`):** All 24 NEAR reports
  observed on 2026-11-14 (12 NearCloud and 12 NearDirect) and all 5 Venice
  dstack reports pin `sha256:079a14b4…` and report `sigstore_verification`
  failed, allowed (see [Scope and evidence](#scope-and-evidence)). The
  checked-in 2026-11-13 `qwen/qwen3.8-27b` and Venice dstack captures fail
  `sigstore_verification` the same way: captures made before the resolver
  hold no registry responses, so their replays still fail the factor.
- **Observed result with the resolver (`2026-12-04`):** NearCloud
  `deepseek-ai/DeepSeek-V4.1-Flash-1017` passed `sigstore_verification`
  through the resolver: Docker Hub's tag `prod-20260702-8e07c35` named index
  `91fdff3c…`, which lists `079a14b4…` as its only `linux/amd64` manifest,
  and its Rekor record carries the `build.yml` identity.
- **Report display:** The [shared coverage report](../../README_ADVANCED.md#supply-chain-evidence-and-policy)
  distinguishes a direct match for the launcher digest from a match through
  its containing index. If the tag search fails, the report gives the cause.
- **Signed-index test coverage:**
  [`TestNearIndexPinnedComposePassesEnforcedSigstore`](../../internal/attestation/sigstore_index_pin_test.go)
  checks that a compose pinning the signed index (`91fdff3c…`) passes the Rekor
  lookup and passes `sigstore_verification` with the factor enforced (using a
  test-built Rekor response).

### Rekor v1 shard order

The signed entry timestamp (SET) covers a global log index, while the Merkle
inclusion proof uses an index within one shard tree. A signed checkpoint
identifies a tree and commits to its size and root, but does not state which
trees preceded it or whether a reported size was final. An untrusted responder
can therefore supply an incorrect shard order or omit a tree, so checking only
the local proof does not establish inclusion at the global position named by
the SET.

The [production Rekor client](../../internal/attestation/rekor.go) does not
yet authenticate checkpoints ([#167](https://github.com/13rac1/teep/issues/167))
or verify an approved shard map, so a passing transparency factor does not
establish the global position. [PR #190](https://github.com/13rac1/teep/pull/190)
proposes signed allowlist updates that could distribute a reviewed shard map
once tree order and finality are established independently before signing.

### Temporary teep policy

The NEAR defaults and the Venice dstack default allow `sigstore_verification`
to fail to accommodate this launcher manifest. This permits
absent entries and lookup errors for every model image, plus gateway images for
NearCloud. The exception is not restricted to this launcher digest.
Restoring default enforcement is a separate policy change and requires live
fleet evidence that every instance passes.

The shared [verification pipeline](../../internal/attestpipeline/pipeline.go)
fetches provenance only for digests whose Rekor search, directly or through a
signed index, succeeded. The
`build_transparency_log` factor and both signer checks
require evidence for every repository and digest pair that needs a
signer. A service with only a tag supplies no digest for a verifier to
authenticate. A signed literal default cannot establish the
[runtime image selection](near_compose_manager.md#teep-status). These
limits also apply to Venice deployments that use the sampled launcher. An operator
who supplies an image without a record can still pass the compose check,
but the enforced signer checks block the request.

The [December public lookup](../../internal/integration/testdata/launcher_index/README.md)
connects the November launcher manifest to index `91fdff3c…`.
[Replays](../../internal/integration/launcher_index_test.go) of the November
Venice dstack, NearDirect and NearCloud reports block without the registry
exchanges. With the separate public responses the launcher passes the
current identity checks. This does not resolve the
[publisher verification defect](../providers/near/near_attestation.md#teep-publisher-verification-defect).
