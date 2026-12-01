# Plan: Signed Allowlist Updates

Status: proposal, no implementation yet.

## Problem

Some factors pass only against an allowlist: MRSEAM and MRTD in
`tee_measurement`, RTMR0 in `tee_hardware_config`, RTMR1 and RTMR2 in
`tee_boot_config`, and the same registers of a gateway in
`gateway_tee_measurement`, `gateway_tee_hardware_config` and
`gateway_tee_boot_config`. teep can enforce such a factor only while its
allowlist holds every value that the provider's fleet runs. The provider changes the
values first: a firmware, kernel or Intel TDX module update produces new
values before a teep release can carry them.

Today the allowlists are Go-coded defaults (`internal/defaults/defaults.go`,
`internal/attestation/dstack_defaults.go`, `internal/provider/chutes/policy.go`,
and `aci.GatewayMeasurementPolicy` in `internal/provider/aci/policy.go` for
the ACI/1 gateway).
For each field, the local TOML policy replaces the default when it sets
that field ([measurement allowlists](../measurement_allowlists.md#merge-order)).
A new value reaches a running installation only through a new release or a
manual TOML edit.

Example: Chutes' unsigned measurement feed
(<https://api.chutes.ai/servers/tee/measurements>, fetched 2026-11-11) lists
a sek8s 1.5.0 row for each hardware class. NEAR's reviewed mirror, the
source of teep's Chutes values
([`chutes_golden_measurements.json` at commit 8e708a64](https://github.com/nearai/cloud-api/blob/8e708a64bd097905720760da40ecaf0b556be3eb/crates/services/src/attestation/chutes_golden_measurements.json),
2026-10-12), lists releases up to 1.4.1. Today teep allows
`tee_boot_config` to fail for Chutes (`ChutesDefaultAllowFail` in
`internal/attestation/report.go`), so it serves an instance whatever
release it runs, including any on 1.5.0. The "Enforcement
and allow_fail" section of [AGENTS.md](../../AGENTS.md) enforces a factor
when every instance in the fleet passes it. An allowlist that lacks the
values of a new release keeps such a factor allowed until a teep release
carries them; enforcing it needs a way to deliver new values without a
release.

A second example: the ACI/1 gateway that Venice, Phala Cloud and NanoGPT
share was deployed again on 2026-11-12 with the MRTD `7fe60787…`, which the
dstack base allowlist does not hold. `gateway_tee_measurement` is allowed to
fail for the three ACI/1 routes and for NEAR Cloud, and the
[ACI/1 gateway gap document](../attestation_gaps/aci_gateway.md) keeps it
allowed until teep verifies an allowlist update without a release. Every
factor whose values come from such an allowlist follows the same rule.

Signed delivery removes the release delay. It does not decide which source
teep accepts for a value (Open decision 5).

## Proposal

teep's allowlists become one file, the allowlist file, published from the
teep repository and signed with Sigstore. teep fetches it and verifies it
from its bundle, with no query to Rekor.

### Publication

- The allowlist file holds every provider's allowlists, a monotonic
  `version`, and the date of publication. Each value names its source (Open
  decision 5).
- If the project chooses the workflow identity (Open decision 1), a GitHub
  Actions workflow of the teep repository signs the allowlist file with
  Sigstore keyless signing. Fulcio issues a short-lived certificate to the
  workflow's OIDC identity, Rekor v2 logs the signature, and an RFC 3161
  timestamp authority timestamps it. The workflow publishes the
  allowlist file with its bundle (`.sigstore.json`), which carries the leaf
  certificate, the signature, the timestamp, and the Rekor entry with its
  inclusion proof and checkpoint.
- A pull request, reviewed like code, makes each change to the allowlist
  file. The workflow signs only a commit of `main`, and the pinned identity
  names the workflow and that ref (verification step 3).

### Fetch and use

- Each teep release embeds the allowlist file current at release time. Its
  `version` is the lowest `version` that teep accepts.
- teep fetches the allowlist file and its bundle at startup and at a fixed
  interval (Open decision 2), one request at a time, from the host of the
  file. It loads the Sigstore trusted root (`TrustedRoot`, a trust root in
  the sense of [docs/writing_style.md](../writing_style.md)) from
  `tuf-repo-cdn.sigstore.dev` at each fetch, as Tinfoil does.
- An allowlist file that verifies and whose `version` is higher than the
  current one replaces the current list. It can add and remove values,
  including values of the embedded file. A removal applies to the next
  admission ([File format](#file-format)).
- teep refuses a lower `version` as a rollback and logs it at warn level.
  An equal `version` with the same digest is no change. teep refuses an
  equal `version` with a different digest and logs it at error level: it
  shows a defect of the signing workflow.
- A fetch or verification failure keeps the current list and logs at warn
  level, with the reason and the current `version`. It never removes the
  current list.
- The local TOML policy keeps precedence, as today: the fetched list
  replaces the Go-coded default layer of the merge order. A field that the
  TOML sets replaces the fetched list for that field, so the installation
  gets neither new values nor removals for it.
- `--offline` sends no fetch. Which list it uses depends on Open decision 7.

### File format

The file is one JSON document. teep verifies the bundle of a fetched or
stored file first, and reads the file only from verified bytes. The embedded
file is part of the release.

- `format` is the version of the format, an integer. It is separate from
  `version`, which numbers the content. A change of values never changes
  `format`.
- `version` and the date of publication are defined in
  [Publication](#publication).
- `sections` holds one named section per kind of value. A new kind of value
  is a new section. It is not a new file and not a new signing path. The
  sections of the first format are the measurement allowlists of the model
  hosts and those of the gateways, by provider. The Phala Cloud session
  audit uses one of two lists, selected by the upstream verifier, and no
  local TOML policy applies to them (`sessionMeasurementPolicy` in
  `internal/provider/phalacloud/session_audit.go`). Phase 1 gives both lists
  a place in the file.
- A register list holds values. Each is 48 bytes in lowercase hex, with its
  source if Open decision 5 requires one. Open decision 5 is settled before
  the first format, because a member added later needs a new format version.

teep decodes the file with `internal/jsonstrict`, and refuses a file with a
malformed value, a duplicate member, or a member of the wrong type. It reads
`format` before it decodes the rest.

**Format version.** teep reads one format version. It refuses a file of any
other format version, keeps its current list, and logs at warn level with
both format versions, the same as a failed fetch. A refused file does not
change the current `version`. The type and place of `format` never change,
so each teep can read it in every later format.

**Unknown section.** teep does not use a section that it does not know. It
logs the name at warn level and uses the other sections. This is less strict
than `response_schema`, which fails on an unknown member of an attestation
response and blocks the request where it is enforced (Tinfoil). A provider
that teep does not know, as a key inside a known section, follows the same
rule.

**Any other unknown member.** Except for an unknown section name or provider
name, teep refuses a file with a member that it does not know, and keeps its
current list. A member that teep ignored could narrow the value next to it,
for example to one register combination. teep would then accept more than
the file says. Such a member needs a new format version.

**Missing section, provider or list.** teep refuses a file that lacks a
section, a provider or a register list that its current file or its embedded
file holds, and keeps its current list. Without this rule, the omission
would be read as a removal or as no policy. The removal of a section, a
provider or a list needs a new format version.

**Empty list.** An empty list is a removal of each value: an evaluator that
reads the list fails every value of that register. Today the code reads an
empty list as no policy (`MeasurementPolicy` in
`internal/attestation/measurement_policy.go`): an empty MRTD list beside an
MRSEAM list with values passes `tee_measurement` with no MRTD check. Phase 1
makes "no list" and "empty list" distinct in `MeasurementPolicy`, its
evaluators, and the parsing and merge of the local policy
(`normalizeAllowlist` and `mergeAllowlists` in `internal/config/config.go`).
There, a field that the TOML does not set is "no list". The TOML refuses an
empty list, as today.

**Embedded file.** The code names the sections, providers and register lists
that the build reads. teep does not start when its embedded file breaks a
rule above, has an unknown section or provider, or lacks one of these. Each
is a defect of the build.

What an unknown section means for an older teep:

| Change in a section that the older teep does not know | Effect on the older teep |
| --- | --- |
| The section adds values | None. The factor keeps the values that the older teep has. |
| The section removes values | None. The removal does not reach it, and it accepts the value if its own list holds it. |
| Values move there from a known section | The known section loses the values, so it is a removal. At the next admission, the older teep fails the factor for them, and blocks where the factor is enforced. |

A removal applies to the next admission. An authorization that teep already
holds stays valid until it is invalidated or evicted or the process exits
([approval withdrawal](../transport/README.md#approval-withdrawal)). Open
decision 13 asks whether a removal also evicts the authorizations that used
the value.

A section whose effect is only to add values can be added without a new
format version. Its later removals reach only a teep that knows the section.
A section that must not be ignored, for example a list of refused values,
needs a new format version, or must be in the first format.

A new format version does not deliver that section to an older teep; only a
newer teep applies it. Unless the project also publishes the previous format
(Open decision 10), it stops every update to the older teep: later
additions, and later removals in the sections that it knows, do not reach it
until it is upgraded.

**Limit on the content.** The signer of the file controls what each section
makes teep accept. For a measurement, that is the firmware, the kernel and
the TDX module that a confidential VM runs on. For a signer identity, a key-releasing authority or an application id, it is the
party that teep trusts. Each new kind of value needs this question answered
first. A kind of the second sort stays out of the file until a review for it
is defined, as Open decision 8 recommends for the gateway identity pins.

### Verification of the bundle

The steps follow the Sigstore client specification (§4) and the Rekor v2
specification in github.com/sigstore/architecture-docs (`client-spec.md`,
`rekor-v2-spec.md`, at commit d4da33eb, 2026-05-19, the last commit of both
files when fetched on 2026-11-11). sigstore-go, which teep already uses for
Tinfoil (`internal/provider/tinfoil/sigstore.go`), implements them.

1. Trust root. Load the Sigstore trusted root through TUF
   (`root.FetchTrustedRootWithOptions`, sigstore-go v1.2.1
   `pkg/root/trusted_root.go` lines 414-421, as Tinfoil does at
   `sigstore.go` lines 165-166). It holds the Fulcio, timestamp authority,
   CT log and Rekor keys. The Rekor v2 shard and its key come from the
   trusted root, never from a hardcoded URL: "clients must discover, via
   TUF, the correct shard to upload to and the correct key to verify an
   inclusion proof with" (`rekor-v2-spec.md` §5.2, lines 113-123).
2. Timestamp. Verify the RFC 3161 timestamp against the timestamp
   authority's key material, over the signature bytes (`client-spec.md`
   §4.2.1, line 225). Rekor v2 returns no signed entry timestamp, so the
   bundle must carry this timestamp (`rekor-v2-spec.md` §4.2, lines
   64-71).
3. Certificate. Validate the certificate path to the Fulcio root with the
   timestamp as the current time (`client-spec.md` §4.3, line 244). Verify
   the embedded SCT with the CT log key (line 246). Check the identity
   against the pinned signer, as exact values, not patterns: the Issuer
   `https://token.actions.githubusercontent.com` (OID
   1.3.6.1.4.1.57264.1.8) and the SubjectAlternativeName
   `https://github.com/<org>/teep/.github/workflows/<file>@refs/heads/main`
   (line 248).
4. Transparency log entry. Rebuild the entry from the bundle's digest,
   signature and certificate, and hash it. Verify the checkpoint signature
   against the Rekor key and server name. Verify the inclusion proof of that
   hash against the checkpoint root (RFC 6962) (`rekor-v2-spec.md` §6.1.4,
   lines 170-182; §7.2, lines 233-241; `client-spec.md` §4.4, lines
   252-258). sigstore-go checks the checkpoint signature
   (`pkg/verify/tlog.go` lines 131-141); the bundle verification of
   sigstore-java before 1.2.0 did not
   ([CVE-2024-54140](https://github.com/advisories/GHSA-jp26-88mw-89qr)). teep does not verify witness co-signatures: sigstore-go
   checks only the log's checkpoint signature, and the specification makes
   them optional for a verifying client (`rekor-v2-spec.md` §7.2, line 241).
5. Signature. Verify the signature over the allowlist file with the leaf
   certificate's key (`client-spec.md` §4.5, line 282).

In sigstore-go: `verify.NewVerifier(trustedRoot,
verify.WithSignedTimestamps(1), verify.WithSignedCertificateTimestamps(1),
verify.WithTransparencyLog(1))` (`pkg/verify/signed_entity.go` lines 89,
127, 185 and 157). Without `WithSignedCertificateTimestamps`, sigstore-go
does not check the SCT (lines 678-683); Tinfoil sets it (`sigstore.go` line
191). `Verify` takes `verify.NewPolicy(verify.WithArtifact(...),
verify.WithCertificateIdentity(...))` (lines 492 and 433). For a Rekor v2
entry, sigstore-go requires an inclusion proof (`pkg/verify/tlog.go` lines
102-104).

**Does a complete bundle need a network call?** No. The client
specification takes as input only the bundle and the root key material
from the policy (`client-spec.md` §4.1, lines 197-207). It says that newer
clients SHOULD NOT offer online verification of Rekor v2 entries (§4.6, line
294). The Rekor v2 specification says that a verifier SHOULD use the
verification material of the signing client "without performing an online
query of the transparency log" (§4.1, lines 56-62), and that a verifying
client "uses the material it is provided with and the public key of the
log" (§7.2, lines 223-241). In sigstore-go, `VerifyTlogEntry`
(`pkg/verify/tlog.go` lines 48-142) uses only the bundle and the trusted
root; it sends no request.

The design therefore sends two kinds of request: the fetch of the allowlist
file and its bundle, and the TUF fetch of the trusted root. Verification
sends no request to Rekor. It needs the trusted root, and
`tuf.DefaultOptions()` leaves the cache validity at its default of 0
(`pkg/tuf/options.go` lines 42-49 and 131-148), so each load contacts the
TUF repository: an outage of `tuf-repo-cdn.sigstore.dev` stops verification
of a new allowlist file, and teep keeps the current list.

What this cannot tell: these are the texts and the code at the stated
versions. Phase 2 tests real bundles of the public instance.

## Constraints of the public Sigstore instance

Checked on 2026-11-10. Source and date per item.

- Rekor v2 reads: a CDN serves the tiles, which clients can cache, and the
  service supports a higher read rate. Rekor v2 returns the inclusion proof
  at upload; the read API is not for computing proofs
  ([Rekor v2 GA](https://blog.sigstore.dev/rekor-v2-ga/), 2025-10-10). The
  design reads no tile: the proof is in the bundle.
- Rate limits: a search of the Sigstore documentation and blog on
  2026-11-10 found no published rate limit for reads, Fulcio issuance or
  Rekor upload. Fulcio certificates are valid for 10 minutes
  ([Fulcio overview](https://docs.sigstore.dev/certificate_authority/overview/),
  checked 2026-11-11). The design signs
  once per published allowlist file and reads nothing from Rekor at
  runtime.
- Service level: a 99.5% availability objective with on-call, not a
  contractual SLA
  ([Sigstore GA](https://blog.sigstore.dev/sigstore-ga-ddd6ba67894d/),
  2022-10-25; [logging overview](https://docs.sigstore.dev/logging/overview/)).
  Status page: status.sigstore.dev. An outage stops signing and the TUF
  fetch, not the verification of an allowlist file already loaded.
- Trust root: `tuf-repo-cdn.sigstore.dev`, GCS behind a CDN. The project
  documents no refresh interval for clients; sigstore-go's
  `LiveTrustedRoot` uses 24 hours (`pkg/root/trusted_root.go` line 475).
  TUF distributes the Rekor v2 shard URLs, which change about every six
  months; never hardcode them
  ([rekor-tiles README](https://github.com/sigstore/rekor-tiles), checked
  2026-11-10).
- Scale: about 20 million new Rekor entries per week
  ([rekor-tiles wiki](https://github.com/sigstore/rekor-tiles/wiki/Client-statistics),
  2026-02-12). The design adds one entry for each published allowlist
  file.

## Open decisions

1. **Signer identity.** The identity of a GitHub Actions workflow of the
   teep repository, or a maintainer's identity (a person signs each
   allowlist file). The workflow identity ties the file to a reviewed
   commit of `main`; a maintainer identity ties it to a person.
   Recommended: the workflow identity.
2. **Fetch interval.** Recommended: at startup and every 6 hours. A shorter
   interval delivers revocations sooner; each fetch is one request to the
   host of the file and one to the TUF repository.
3. **Host of the file.** A GitHub release asset or the raw file of a tag in
   the teep repository, or a separate host. The host is not trusted: the
   bundle authenticates the file. Recommended: a GitHub release asset of
   the teep repository.
4. **Review of removals.** A removal revokes a value that installations
   accept. Recommended: a removal names the reason and the evidence, and a
   second reviewer approves it.
5. **Source per value.** Whether each value records its trusted source: for
   example the provider's unsigned feed with the content hash of the
   fetched copy, or a reviewed mirror such as NEAR's file at a commit. For
   Chutes the question is open: whether teep takes values from Chutes'
   unsigned feed, pinned by the content hash of each fetched copy, or waits
   for NEAR's mirror. Recommended: record the source and
   its content hash or commit for every value.
6. **Maximum age of the list.** A party that blocks the fetch keeps
   installations on an old list: no new values, and no revocation. Options:
   no expiry (the current list stays valid, and the log shows its age); a
   maximum age after which teep logs at error level; or a maximum age after
   which teep fails the factors that use the list. Failing them is
   fail-closed, but it turns a fetch outage into a service outage.
   Recommended: a maximum age that logs at error level.
7. **Persistence.** Whether teep keeps the last verified allowlist file and
   bundle on disk and verifies them again at startup. Without it, a restart
   goes back to the embedded file: a restart without network loses newer
   values, and the host can serve any older signed file whose `version` is
   above the embedded one, which undoes later removals. Persistence also
   decides whether `--offline` uses the stored file or the embedded file.
   Recommended: persist, verify again at startup, and use the stored file
   with `--offline`.
8. **Gateway identity pins.** The accepted gateway app ids and dstack-KMS
   roots (`aci.GatewayPins`, `internal/provider/aci/keyset.go`) are lists
   that change with a gateway deployment too: the deployment of 2026-11-12
   blocked every ACI/1 route through the enforced `aci_key_custody` until a
   teep change added its pair. They differ from measurements: they name the
   key-releasing authority and the application that teep accepts as the
   gateway, so the signer of a file that carries them would control which
   gateway teep trusts. Options: keep them in a teep release only; or carry
   them in the allowlist file with a stricter review (for example the
   on-chain evidence recorded for each pair, as the comment of the
   2026-11-12 pair records it). Recommended: keep them in a release until
   the review of a pin is defined.
9. **Trusted root for replay and `--offline`.** The design loads the
   Sigstore trusted root through TUF at each fetch, as Tinfoil does. A
   Tinfoil capture records no trusted root, so its replay without network
   cannot verify the Sigstore bundle: the re-verification of the
   2026-11-13 Tinfoil captures with no network failed on the TUF fetch. The
   same holds for a verified allowlist file. Options: record the trusted
   root in each capture and with the stored file, or embed a trusted root in
   each release for replay and `--offline`. This is the same decision as
   for Tinfoil's bundles.

10. **Older installations after a new format version.** Options: none, so an
    older teep keeps its list until it is upgraded; publish the previous
    format beside the new one for a stated time; or make a newer format
    version an error-level log, or a failure of the factors that use the
    list, after a stated time. Publishing both formats delivers the removals
    of the known sections to older installations. It does not deliver a
    section that the older format cannot hold. Each format then has its own
    file name, which a teep build fixes. Both files carry the same
    `version` and come from one commit and one workflow run, and the rule on
    an equal `version` compares digests only within one format. teep reads
    one format only, so the code keeps no compatibility; the cost is that
    the workflow generates, and the review covers, two files for that time.
    Recommended: publish both for a stated time. After it, an installation
    that is not upgraded gets no removals, and the maximum age of Open
    decision 6, as recommended, only logs that.
11. **Stored file of another format.** With persistence (Open decision 7),
    an upgraded or downgraded teep can find a stored file of another format
    version, with a `version` above the embedded one. Options: use the
    embedded file, which accepts again the values that were removed since it
    was made; or fail the factors that use the list until a fetch succeeds
    or a release embeds at least that `version`. In both, the stored
    `version` stays the lowest that a fetched file may have. Recommended:
    fail the factors. The first option is a fallback to a less strict check,
    which [AGENTS.md](../../AGENTS.md) does not permit. The cost is an outage
    of the enforced factors after a format change without network.
12. **Removal of a value that a local policy accepts.** A field of the local
    TOML policy replaces the list, so a removal in the file does not reach
    it (Fetch and use). A local decision of the attestation cache proposal
    (Relation to other work) could keep a removed value accepted in the same
    way. Options: keep local precedence for removals too, with a warn-level
    log that names the removed value that the local policy still accepts; or
    a section of refused values that local policy cannot override. That
    section can be in the first format without a new format version, because
    no teep reads the file yet. The log of the first option needs a record
    of removed values in the file: without it, the log ends at a restart or
    an upgrade, when no file that teep holds names the value. Decide this
    before the first format is fixed.
13. **Cached authorizations after a removal.** Options: a removal applies
    only to the next admission, and an operator restarts teep to withdraw an
    approval, as today; or teep also evicts each authorization that used the
    removed value, so the next request needs full verification. The second
    option changes the approval-withdrawal rule of
    [AGENTS.md](../../AGENTS.md), the code-review instructions and the
    transport reference. Without it, a removal reaches no authorization that
    a running teep holds.

## Relation to other work

- **Attestation cache proposal.** A proposal that is not merged
  ([pull request 158](https://github.com/13rac1/teep/pull/158)) adds
  `teep cache --update-whitelist`, which records an operator's local
  decisions: pins of observed values, trusted on first use, and exceptions
  for selected failures. Published sections can reduce its use. A value in
  the file is a reviewed reference with a recorded source. A pin is the
  choice of one operator: it records the observed evidence and a reason, and
  no trusted reference established the value before. The local policy keeps
  precedence over the fetched file; Open decision 12 asks whether that holds
  for a value that the file removes.

  The list is from the inventory of its decisions (its section 5a), read at
  commit `d8c529d7`. It is a proposal, so its kinds can change.

  | Kind in the proposal | As a section of the file |
  | --- | --- |
  | Unlisted TDX MRSEAM, MRTD and RTMR values | Yes. The first sections hold these kinds of value, as a list per register. A pin of the proposal matches a combination of registers, which these lists cannot express. |
  | Unlisted SEV launch measurement | Possible, in the MRTD list, but no default list holds one today. Only Tinfoil serves SEV evidence. Its gateway check reads the list (`evalGatewaySEVMeasurement`); its model check passes on the signed code reference before it reads the list (`evalTEEMeasurement`). |
  | Recognized image repository | Candidate. The proposal says that recognition alone grants no signature trust. Open decision 8 comes first. |
  | Component or provider signer (OIDC identity or key fingerprint) | No, until Open decision 8 is answered for it. The value names whom teep trusts. |
  | Venice ACI/1 KMS root and gateway application id | No. These are the pins of Open decision 8. |
  | Compose hash or image digest | Not examined. The proposal says that the current image policy has no universal list of expected digests. |
  | Measurement that a signed reference does not cover, missing provenance, tag-only image (as a pin of the configuration), outdated TCB, revoked or expired material, unregistered hardware | No. The proposal classes each as an elevated-risk decision of one operator. In the file it would waive a check for every installation. |
  | Failures that the proposal does not support as decisions, for example an invalid signature | No. |

  This plan does not examine the other parts of the proposal: the stored
  evidence, the collateral, and the trust metadata. Three of its rules
  depend on how the two designs meet:

  - It resolves the base policy before it applies decisions, and a changed
    configured list makes a pending decision proposal stale. It does not
    state whether a fetched list is part of that base policy.
  - Its running service does not reload policy, while this plan replaces the
    list of a running teep. The transport reference says that teep has no
    live policy reload; phase 3 changes it.
  - It replaces the `--update-config` flag with its decision workflow. The
    Measurement allowlists item then changes.

- **Fixtures.** The repository keeps one current capture per provider and
  attestation format, in `internal/integration/testdata/current/`, and
  replaces it with a new capture on a refresh
  ([testing](../transport/testing.md)). A capture keeps every signed record,
  so teep cannot reduce its size. A replay must verify against the list
  that applied at capture time, or a later removal fails the current
  fixture until its refresh. The capture manifest records the `version` and
  the digest of the allowlist file, and replay uses that file and its
  bundle (Open decision 9).
- **Measurement allowlists.** The
  [cross-check](../measurement_allowlists.md#2-cross-check-values) and
  [rolling update](../measurement_allowlists.md#rolling-updates) procedures
  become the review of a pull request to the allowlist file: add the new
  values before a rollout, and remove the old values after it. The
  `--update-config` command, which creates a first allowlist from observed
  values, stays a local tool; its output is a local TOML policy, not the
  published file.
- **Enforcement rule.** The "Enforcement and allow_fail" section of
  [AGENTS.md](../../AGENTS.md) enforces a factor when every instance passes
  it. A factor whose values come from an allowlist stays allowed to fail
  until teep delivers allowlist updates without a release; this plan is
  that delivery path. With it, a missing allowlist value no longer needs a
  release, and a factor still needs live fleet data that shows every
  instance passes it before it is enforced, in its own change.

## Phases (one commit each, after the decisions)

1. The allowlist file format with its section rules, the embedded file, and
   the merge order; no fetch. The Go-coded defaults move into the embedded
   file. "No list" and "empty list" become distinct. Tests cover the parsing
   rules of File format, an empty list in each evaluator, and a TOML field
   that is not set.
2. The signing workflow, run on a test file, and the bundle verification
   with sigstore-go and the pinned identity; unit tests with bundles
   recorded from that workflow and with changed bundles (signature,
   identity, checkpoint, inclusion proof, timestamp, SCT).
3. The fetch, the `version` rule, the failure behavior, the rules of File
   format that keep the current list, and the decisions on the maximum age,
   persistence and Open decisions 10 to 13; concurrency tests for the
   replacement of the list under load. The same commit updates the
   transport reference (approval withdrawal, live policy reload), and
   AGENTS.md and the code-review instructions if Open decision 13 changes
   their rule.
4. The publication of the allowlist file; documentation in
   `measurement_allowlists.md`.
