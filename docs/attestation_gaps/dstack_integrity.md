# Dstack Integrity Chain: In-Band Discovery Gap

Dstack-based confidential inference providers do not publish complete,
authenticated reference measurements for their firmware, operating systems and
hardware configurations. Customers must maintain approved measurements outside
the attestation exchange. Infrastructure updates can then force a choice between
blocked requests and accepting machine software they cannot fully authenticate.

## The Problem

A malicious operator or an attacker who controls a provider's deployment can
choose the software that handles customer data inside a confidential machine.
That software can read or change the prompts, responses and credentials
available to it; encrypting the connection does not protect data from the
software that receives it. A client that authenticates the machine and its
connection still needs independent evidence that the installed software is
approved.

Providers do not supply all the authenticated reference values needed to
recognize approved firmware, operating systems and hardware configurations.
Customers can maintain their own approved values, but ordinary infrastructure
updates can then block service until those values are reviewed and updated.
Accepting unrecognized values restores service while removing that check
against compromised software.

Application-image discovery has a separate limitation; see
[NEAR image provenance](near_image_provenance.md).

## Impact

### Security: accepting unrecognized machine software

- **Who:** A malicious operator or an attacker who controls deployed firmware or operating-system software.
- **What they do:** Run an unapproved version while the client permits unrecognized measurements.
- **What they get:** Access to customer data processed by the affected machine, subject to the control gained over its software.
- **What stops it today:** Reviewed approved measurements can block unexpected software. Hardware authentication and encrypted connections do not supply missing software approval.

An ordinary upgrade can produce the same unfamiliar measurements, so observing
new values alone does not establish that they are safe.

### Availability: preventing verification of legitimate deployments

- **Who:** An attacker who can disrupt access to software releases or measurement references.
- **What they do:** Prevent clients from obtaining approved reference measurements for a deployment.
- **What they get:** The ability to interrupt service when clients require all approval evidence.
- **What stops it today:** Locally maintained approved measurements reduce this dependency, but do not establish approval of an unfamiliar deployment.

Legitimate infrastructure updates and unavailable reference sources can cause
similar interruptions without an attacker; service can remain blocked until
operators obtain and review the required measurements.

---

## Technical Background

### TDX Measurement Registers

Intel TDX does not know what Docker Compose is. It does not pull container images, parse YAML, or orchestrate workloads. TDX does one narrower but critical job: it measures VM state and produces a hardware-signed quote containing those measurements.

The key registers are:

| Register | What it measures | What determines its value |
|----------|-----------------|--------------------------|
| `MRSEAM` | Intel TDX module identity | TDX module version and platform generation |
| `MRTD` | Virtual firmware (OVMF) image | Dstack OS image version (deterministic per build) |
| `RTMR0` | Hardware and boot-policy config | vCPU count, memory size, GPU count, QEMU version |
| `RTMR1` | Linux kernel binary | Dstack image build |
| `RTMR2` | Kernel cmdline, initrd, rootfs | Rootfs configuration per deployment |
| `RTMR3` | Runtime events | Compose hash, instance ID, key provider (replayable from event log) |
| `MRCONFIGID` | 48-byte config field | Set by dstack to `0x01 \|\| SHA256(app_compose)` |
| `REPORTDATA` | Caller-bound binding field | Nonce and TLS key binding |

The security meaning of these registers is not symmetric:

- `MRSEAM`, `MRTD`, and `RTMR0`–`RTMR2` establish whether the **platform and guest boot chain** are trustworthy — the firmware, kernel, and hardware configuration that run before any application code
- `RTMR3` and `MRCONFIGID` establish whether **runtime metadata and app configuration** match what dstack reported — the Docker Compose manifest and runtime events

This distinction is the root of the maintenance problem. The application-layer registers (`RTMR3`, `MRCONFIGID`) are verified in-band from the attestation evidence itself. The boot-chain registers (`MRSEAM`, `MRTD`, `RTMR0`–`RTMR2`) must be compared against externally-sourced expected values — and those expected values are what providers do not publish.

### Full Dstack TDX Authentication

Dstack's attestation model layers application-level bindings on top of TDX's hardware measurements. The upstream [dstack attestation guide](https://github.com/Dstack-TEE/dstack/blob/master/attestation.md) and Phala's [Trust Center Technical Details](https://docs.phala.com/dstack/trust-center-technical) and [Verify the Platform](https://docs.phala.com/phala-cloud/attestation/verify-the-platform) documentation describe the intended verification story:

1. build or reproduce the dstack base image
2. derive expected values for firmware and boot-chain registers for a specific deployment shape
3. identify the expected Intel TDX module version
4. verify the quote against those expected values
5. replay the event log to validate runtime measurements
6. verify that the compose manifest is bound to the attested TD

In other words, dstack attestation combines **boot-chain measurements** (is this the right platform?) with **application measurements** (is this the right workload?). The compose file is only one input into that larger chain.

The trust chain looks like this:

```mermaid
graph TD
    A["Intel TDX module\nMRSEAM"] --> B["Virtual firmware / TD image\nMRTD"]
    B --> C["Boot policy and virtual hardware\nRTMR0"]
    B --> D["Kernel and boot loader\nRTMR1"]
    D --> E["Cmdline, initrd, rootfs\nRTMR2"]
    E --> F["dstack runtime"]
    F --> G["MRCONFIGID = 0x01 || SHA256(compose)"]
    F --> H["RTMR3 event log extensions"]
    F --> I["Containers launched from compose"]

    style A fill:#9f9,stroke:#333
    style B fill:#9f9,stroke:#333
    style C fill:#ff9,stroke:#333
    style D fill:#ff9,stroke:#333
    style E fill:#ff9,stroke:#333
    style F fill:#ff9,stroke:#333
    style G fill:#9f9,stroke:#333
    style H fill:#9f9,stroke:#333
    style I fill:#ff9,stroke:#333
```

Green nodes have authoritative reference sources (MRSEAM from Intel and MRTD
from dstack reproducible builds) or bindings that can be checked against the
supplied evidence (MRCONFIGID and RTMR3). Yellow boot-chain nodes require
additional expected values that vary with deployment configuration. The yellow
container node requires separate image evidence: binding a compose file to a
quote does not independently authenticate the publishers of its images.

Measurement allowlists can enforce boot-chain expectations where values have
been obtained and reviewed. They do not close NEAR's
[application-image discovery gap](near_image_provenance.md).

The yellow boot-chain nodes require external expected values. The lack of an authenticated delivery channel for those values creates the operational tension described in [The Problem](#the-problem):

- **Strict pins** cause verifiers to fail closed when a provider changes infrastructure, blocking inference until the operator updates allowlists
- **Relaxed pins** let measurement drift pass silently, potentially masking a lower-stack compromise as a routine update
- **Per-deployment-class variation** in RTMR0 and RTMR2 means a fleet with multiple hardware profiles needs multiple pinned values, all maintained manually

---

## Detailed Gap Analysis

### Publicly Available Reference Values

Investigation of GitHub source code, release artifacts, and third-party verifiers reveals that several register values **can** be determined from public sources today, even though neardirect and nearcloud do not explicitly publish them in-band. This per-register analysis demonstrates exactly where the in-band discovery gap lies.

#### MRSEAM: Fully Determinable from Intel Releases

Intel publishes MRSEAM hashes directly in their official TDX module release notes at `intel/confidential-computing.tdx.tdx-module`. The observed MRSEAM values in teep's captured attestation data map to specific Intel releases:

| MRSEAM | TDX Module Version | Platform | Observed In |
|--------|-------------------|----------|-------------|
| `49b66faa451d19eb...` | **1.5.08** | Sapphire/Emerald Rapids | neardirect, venice |
| `7bf063280e94fb05...` | **1.5.16** | Sapphire/Emerald Rapids | nanogpt (nearcloud) |
| `476a2997c62bccc7...` | **2.0.08** | Granite Rapids | (not yet observed) |
| `685f891ea5c20e8f...` | **2.0.02** | Granite Rapids | (not yet observed) |
| `d0d80c085166ba78...` | **1.5.20** | Sapphire/Emerald Rapids | tinfoil_v3_direct (glm-5-2 on B200) |
| `5b38e33a6487958b...` | **1.5.06** | Sapphire/Emerald Rapids | (Phala docs, older) |
| `489e585f1c54bc5a...` | **1.5.24** | Sapphire/Emerald Rapids | NEAR model CVMs (2026-11-14) |
| `2d2de102461684f1...` | **2.0.18** | Granite Rapids / Clearwater Forest | nearcloud gateway (2026-11-14) |

The "Observed In" column records the capture that first showed each value. On 2026-11-14 the NEAR and Venice dstack model CVMs showed `489e585f` (1.5.24) and `7bf06328` (1.5.16), the private-ai-gateway `7bf06328`, and the nearcloud gateway `2d2de102` (2.0.18); no capture showed `49b66faa` (1.5.08).

The complete list of MRSEAM-to-version mappings is available from Intel's release pages. Tinfoil (`tinfoilsh/tinfoil-python`) also maintains a curated list of accepted MRSEAM values with version labels.

**Implication:** MRSEAM can be pinned today using Intel-published values. A reasonable policy is to allow the set of non-deprecated 1.5.x+2.0.x module versions. This does not require any provider cooperation.

#### MRTD: Deterministic Per Dstack Image Version

The captures before 2026-11-14 across neardirect, venice, and nanogpt (nearcloud) shared a single MRTD value:

```
b24d3b24e9e3c16012376b52362ca09856c4adecb709d5fac33addf1c47e193da075b125b6c364115771390a5461e217
```

This value appears in 34 GitHub repositories, including dstack's own verifier fixtures and the Atlas aTLS library's production examples. The Atlas `BOOTCHAIN-VERIFICATION.md` documents that this MRTD is produced by running `dstack-mr measure` against the **dstack-nvidia-0.5.4.1** release from `nearai/private-ml-sdk`.

MRTD is deterministic for a given dstack OS image version because it measures only the virtual firmware (OVMF) binary — it does not vary with CPU count, memory, or GPU configuration.

On 2026-11-14 no capture had this value: the NEAR and Venice dstack model CVMs had `df4d77c8…` (dstack-nvidia-0.5.11 and 0.5.12), and the gateways had `7fe60787…` (dstack-0.5.12). Since then NEAR has moved to dstack-nvidia-0.5.15 (MRTD `e107136c…`). teep allows the three values: the gateway value only for gateways, the others for every dstack provider. The NanoGPT model backends ran sek8s, not dstack (MRTD `261ce538…`).

**Implication:** MRTD can be computed from the reproducibly-built dstack image using the `dstack-mr` tool from the dstack repository. Because all providers that run the same dstack version have the same MRTD, an operator can also pin the served value by observation. When the dstack image is updated, the new MRTD can be re-derived.

#### RTMR0: Per-Deployment-Class (CPU/RAM/GPU Configuration)

The RTMR0–RTMR2 tables below record the captures before 2026-11-14. On 2026-11-14 every NEAR and Venice dstack model CVM had the same three values: RTMR0 `bc122d14…`, RTMR1 `4ae60980…` and RTMR2 `bd67ab75…`.

RTMR0 measures the virtual hardware configuration (vCPU count, memory size, PCI hole, GPU count, NVSwitch count, hotplug, QEMU version). The captures before 2026-11-14 showed three values:

| RTMR0 | Observed In |
|-------|-------------|
| `bc122d143ab76856...` | neardirect, nanogpt/glm-4.7, glm-5 |
| `6ffe4a2c12f07ecc...` | nanogpt/gemma-3-27b, glm-4.7-flash, gpt-oss-120b, and 3 more |
| `0cb94dba1a977341...` | venice, nanogpt/qwen3-30b |

The Atlas `BOOTCHAIN-VERIFICATION.md` explains that RTMR0 varies with hardware configuration and must be computed per-deployment-class using `dstack-mr measure --cpu N --memory SIZE --num-gpus G ...`.

**Implication:** RTMR0 cannot be derived without knowing the exact hardware configuration of each deployment. Providers must either publish these values per deployment class, or operators must pin observed values.

#### RTMR1: Per Kernel Version (2-3 Variants)

RTMR1 measures the Linux kernel binary. The captures before 2026-11-14 showed three values:

| RTMR1 | Observed In |
|-------|-------------|
| `c0445b704e4c4813...` | neardirect, venice, most nanogpt models (7 captures) |
| `6e1afb7464ed0b94...` | nanogpt/gemma-3-27b, gpt-oss-20b, qwen2.5-vl (used in Atlas production examples) |
| `920eb831509b58bf...` | nanogpt/gpt-oss-120b only |

The multiple values suggest either different dstack image builds or different kernel configurations across nearcloud's fleet.

**Implication:** RTMR1 is deterministic for a given dstack image, so it can be computed via `dstack-mr measure` from the reproducible build artifacts. The current observed values can be pinned to detect unexpected kernel changes.

#### RTMR2: Per Image

RTMR2 measures the kernel command line, initrd, and rootfs. The captures before 2026-11-14 showed five values. The cause of that variation is not established.

**Implication:** RTMR2 can be computed for a published dstack release: the value in the NEAR policies for dstack-nvidia-0.5.15 was reproduced with `dstack-mr measure` (see [measurement allowlists](../measurement_allowlists.md)). A value from no published release must be provider-published or observed and pinned.

#### RTMR3: Replayable from Event Log (Already Verified)

RTMR3 is computed by the dstack runtime from the compose hash, instance ID, key provider, and other runtime events. Teep already verifies RTMR3 by replaying the event log, so this register does not have a reference-value gap.

### Summary of Per-Register Gap Status

| Register | Derivable From Public Sources? | In-Band Discovery? | Gap Status |
|----------|-------------------------------|-------------------|------------|
| `MRSEAM` | Yes — Intel TDX module releases | No | Closable without provider cooperation |
| `MRTD` | Yes — dstack reproducible builds | No | Closable without provider cooperation |
| `RTMR0` | No — requires hardware config | No | **Open — requires provider publication** |
| `RTMR1` | Yes — dstack reproducible builds | No | Closable without provider cooperation |
| `RTMR2` | Yes, for a published dstack release | No | Closable for published releases |
| `RTMR3` | N/A — verified in-band | Yes | No gap |
| `MRCONFIGID` | N/A — verified in-band | Yes | No gap |

The core of the gap is `RTMR0`, which needs the hardware configuration of each deployment. `MRSEAM`, `MRTD`, `RTMR1` and `RTMR2` can be taken or computed from public sources for a published release, though the process is manual and must be repeated for each release.

---

## Remediation

### What Providers Should Publish In-Band

Verifiers can enforce measurements today, but the enforcement is only as good as the operator's ability to source and maintain allowlist values. To make this reliable, providers should publish measurement baselines **in-band** as part of their attestation or image metadata, in a format verifiers can consume automatically.

At minimum, a provider should publish:

1. the dstack OS or equivalent CVM image version used in production
2. the CPU and RAM configuration for each deployment class, because these affect `RTMR0`
3. the expected TDX module version and corresponding `MRSEAM`
4. reference values for `MRTD`, `RTMR0`, `RTMR1`, and `RTMR2` for each supported deployment class
5. the event-log format and any runtime identifiers needed to interpret `RTMR3`
6. the raw `app_compose` manifests for both gateway and model CVMs where both exist
7. the image digests and provenance expectations for every compose-listed component image

That publication set would let verifiers automatically resolve and validate measurement baselines instead of relying on operator-maintained pins.

### Implementation Options

#### Option A: Signed Measurement Manifest

The cleanest approach is to publish a signed, versioned measurement manifest alongside the compose and image provenance materials. This is the key missing piece: an authenticated, machine-readable format that verifiers can fetch and verify without operator intervention.

**Manifest contents.** Each manifest should be immutable and scoped to a concrete deployment class, for example a specific gateway image version or inference image version with a fixed CPU and RAM profile. A practical manifest should include:

- provider name and environment
- deployment role: gateway, inference, or both
- dstack base-image version or source revision
- TDX module version
- CPU count and memory size
- `MRSEAM`
- `MRTD`
- `RTMR0`
- `RTMR1`
- `RTMR2`
- expected event-log schema or version
- `app_compose` digest
- compose-listed image digests and repository identities
- issuance timestamp, validity period, and replacement version

**Authentication mechanism.** To fit existing supply-chain verification posture, providers should publish the manifest in the same style they publish compose-listed images:

1. sign the manifest with Sigstore
2. record it in Rekor
3. host it at a stable versioned location or API endpoint

This mirrors the provenance model already used for container images. Verifiers can then confirm:

- the manifest was issued by the expected provider identity
- the manifest has not been tampered with
- the manifest version corresponds to the compose and image digests being attested

If Sigstore is not practical, the next-best option is a provider-signed JSON manifest served from a stable HTTPS endpoint with a pinned signing identity. What matters is that the measurement baselines are authenticated, versioned, and machine-readable.

#### Option B: Tinfoil V3 Model (Existing Implementation)

Tinfoil's V3 attestation format is a concrete implementation of the recommended in-band publication model. Tinfoil's `pri-build-action` GitHub Actions workflow computes expected measurement values for every deployment configuration and publishes them as a signed Sigstore bundle (DSSE in-toto attestation with a `snp-tdx-multiplatform/v1` predicate) in the Rekor transparency log.

Verifiers fetch the Sigstore bundle for the deployment's GitHub repository and tag, verify the DSSE signature against the Sigstore root of trust (Fulcio certificate, SCT, transparency log entry), extract the measurement predicate, and compare every register value against the hardware attestation report. This addresses the boot-measurement publication problems described in [The Problem](#the-problem), provided the matching bundle is available and verifies:

1. **No silent breakage.** Infrastructure changes that produce new measurements also produce new bundles — there is no window where measurements drift without a corresponding update to the verification baseline.

2. **No safety/availability trade-off.** The Sigstore bundle is the canonical source of truth for what measurements to expect. Verifiers enforce exact matches — no manual pinning, no relaxed enforcement needed for boot-chain registers.

3. **Upgrades are distinguishable from compromises.** Measurement baselines are authenticated by Sigstore (bound to a specific GitHub repository, workflow, and tag via Fulcio OIDC identity). A compromised lower stack produces measurements that do not match any published bundle. The distinction is cryptographic, not observational.

In addition to the per-deployment code measurement bundle, Tinfoil publishes a separate Sigstore-attested hardware measurements registry (`tinfoilsh/hardware-measurements`) containing expected MRTD and RTMR0 values for each supported hardware platform. Verifiers cross-check the attested values against this registry as a second verification layer.

Unlike dstack, where RTMR0 varies with CPU/RAM/GPU count and operators must maintain multiple pinned values per deployment class, each Tinfoil Sigstore bundle is scoped to a specific deployment configuration. Changing the hardware profile produces a new bundle. This eliminates the fleet management burden that makes dstack measurement maintenance particularly difficult.

### Deployment Priority

1. **Fastest path (no provider cooperation):** Pin `MRSEAM` from Intel releases, `MRTD` and `RTMR1` from dstack reproducible builds, and `RTMR0`/`RTMR2` from observed values. This is achievable today but fragile across version changes.

2. **Strongest path (provider cooperation):** Adopt a Sigstore-based publication model (Option A or B above). This provides cryptographic authentication of all measurement baselines and eliminates the maintenance burden entirely.

3. **Intermediate path:** Providers publish per-deployment-class reference values at a stable HTTPS endpoint, even without Sigstore signing. This reduces the discovery burden while the authenticated publication mechanism is developed.

### Practical Recommendations

**For providers:**

1. publish measurement baselines in-band as part of image metadata or an API endpoint, in a signed and machine-readable format
2. include per-deployment-class values for `MRSEAM`, `MRTD`, `RTMR0`, `RTMR1`, and `RTMR2`
3. bind baseline publication to the same release lifecycle as the compose file and component image digests
4. announce measurement changes **before** rolling out infrastructure updates, so verifiers can pre-configure new allowlist values
5. publish reproducible build guidance or immutable references for the dstack base image so that `MRTD` and `RTMR1` can be independently derived

**For verifier operators:**

1. configure measurement allowlists using observed values (see [Measurement Allowlists](../measurement_allowlists.md) for details)
2. cross-check `MRSEAM` against Intel-published TDX module releases and `MRTD` against dstack reproducible builds where possible
3. pin `RTMR0`–`RTMR2` from observed values as a drift-detection measure; understand that observed-value pins detect unexpected changes but are not independently verifiable without provider-published hardware configurations
4. treat compose binding as necessary but insufficient on its own
5. when in-band authenticated baselines become available, prefer them over manual pinning

---

## References

- **Intel TDX Module releases:** `intel/confidential-computing.tdx.tdx-module` (GitHub releases with MRSEAM hashes)
- **Tinfoil Python verifier:** `tinfoilsh/tinfoil-python` (`attestation_tdx.py`, curated MRSEAM list)
- **dstack reproducible builds:** `Dstack-TEE/meta-dstack` and `nearai/private-ml-sdk` (releases)
- **dstack measurement calculator:** `dstack-mr` tool in `Dstack-TEE/dstack`
- **Atlas aTLS library:** `concrete-security/atlas` (`BOOTCHAIN-VERIFICATION.md`, production measurement examples)
- **Phala attestation docs:** `Phala-Network/phala-docs` (attestation fields reference)
- **Phala Trust Center:** [Trust Center Technical Details](https://docs.phala.com/dstack/trust-center-technical) and [Verify the Platform](https://docs.phala.com/phala-cloud/attestation/verify-the-platform)
- **dstack attestation guide:** [dstack attestation.md](https://github.com/Dstack-TEE/dstack/blob/master/attestation.md)
- **dstack attestation tutorial:** `Dstack-TEE/dstack` (`docs/tutorials/attestation-verification.md`)
- **Application-image evidence and sources:** [NEAR image provenance](near_image_provenance.md) and [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)

---

## Teep Status

### Current Enforcement

When a provider supplies a quote, event log, and compose manifest, teep can check the boot chain and bind the supplied runtime configuration:

- verify the TDX quote structure and PCS collateral
- verify caller binding through `REPORTDATA` where the provider-specific protocol supports it
- check `MRSEAM` and `MRTD` against allowlists under `tee_measurement` (`MRSEAM` values come from Intel, `MRTD` values from dstack)
- check `RTMR0` under `tee_hardware_config` and `RTMR1`–`RTMR2` under `tee_boot_config`
- verify `MRCONFIGID` against the published compose manifest (`compose_binding`)
- replay the event log and check `RTMR3` consistency (`event_log_integrity`)
- check the gateway's `MRSEAM` and `MRTD` under `gateway_tee_measurement`, and its `RTMR0`–`RTMR2` under `gateway_tee_hardware_config` and `gateway_tee_boot_config` (NEAR Cloud and the ACI/1 providers)

teep ships default allowlists: `MRSEAM` and `MRTD` in `internal/attestation/dstack_defaults.go`, and `RTMR0`–`RTMR2` per provider in `internal/provider/{neardirect,nearcloud,venice,nanogpt}/policy.go`. The NearCloud gateway list has `RTMR0`–`RTMR2` values; the list for the ACI/1 gateways has none. Whether a failure blocks comes from each provider's default `allow_fail` list:

- `compose_binding` and `event_log_integrity` are enforced for neardirect, nearcloud and venice (dstack), and allowed for nanogpt and phalacloud.
- `tee_measurement` is enforced for venice (dstack), and allowed for neardirect, nearcloud, nanogpt and phalacloud.
- `tee_hardware_config` and `tee_boot_config` are allowed for every dstack provider. On 2026-11-14 they failed without blocking: `tee_boot_config` on every NEAR and Venice dstack report, and `tee_hardware_config` on every Venice dstack report. The NEAR lists have since gained the `RTMR1` and `RTMR2` of dstack-nvidia-0.5.15; the Venice list has not.
- `gateway_tee_measurement` is allowed for nearcloud and for the ACI/1 providers.

Boot-chain checks use the effective measurement policy. NearDirect and NearCloud
report `tee_measurement` failures without blocking requests by default, even
when operators configure custom lists. To enforce the check, omit the factor
from the effective `allow_fail` list. NearCloud applies the same rule to
`gateway_tee_measurement`. Approval of application images requires separate
publisher evidence for the bound compose.

Because providers do not publish authenticated measurement baselines in-band, teep operators must either derive values from source (feasible for `MRSEAM` and `MRTD`, difficult for `RTMR0`–`RTMR2` without hardware specs) or bootstrap them from observation (`teep verify --update-config`). Either way, the operator bears the burden of detecting and responding to legitimate infrastructure changes, with no automated mechanism to distinguish a routine dstack upgrade from a compromised lower stack.

### Policy Configuration

teep ships the default allowlists named above. A list configured in `[providers.<name>.policy]` replaces the default for that provider and field; it is not added to it. A list in `[policy]` replaces the default of every provider that has no list of its own for that field, Chutes included. A configured list must therefore hold every value that the provider serves, or the factor fails. For venice dstack models, which enforce `tee_measurement`, a configured `mrtd_allow` without the served value blocks every request. neardirect and nearcloud report that failure and do not block by default. The configuration format is TOML:

```toml
[providers.neardirect.policy]
mrtd_allow = [
  "df4d77c857de652bd0fafa343a2026b51071ee03773d076d283abf1a7d36ff91ffa279ee4a617ac664f7e2a2c8d5891b",  # dstack-nvidia-0.5.11 and 0.5.12
  "e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae",  # dstack-nvidia-0.5.15
]
```

`teep verify --update-config` adds the values of the report it reads to the lists in `[providers.<name>.policy]`; it does not copy the default list. Without an earlier list, `mrseam_allow` and `mrtd_allow` then hold only the observed values. On 2026-11-14 neardirect served two MRSEAM values (`489e585f` and `7bf06328`), so with a list made from one report the instances that have the other value fail `tee_measurement`. The failure blocks only if the effective `allow_fail` list omits the factor.

Where the default `RTMR0`–`RTMR2` lists do not hold the served values, pin the observed values to detect changes until providers publish.

### Measurement Values in Reports

`buildMetadata` in `report.go` stores the full hex values of `mrseam`, `mrtd` and `rtmr0`–`rtmr3` in the report metadata. `teep serve` returns them in the JSON report at `GET /v1/tee/report`. The text report of `teep verify` does not show them; `teep verify --update-config` writes them to the configuration file.

### With Published Manifests

With authenticated measurement manifests in place, teep could:

1. fetch the provider's measurement manifest for the declared deployment class
2. verify the manifest signature and provenance
3. load the manifest's `MRSEAM`, `MRTD`, and `RTMR0-2` values into policy allowlists
4. compare the attested quote fields against those exact values
5. replay the event log for `RTMR3`
6. verify `MRCONFIGID` against the raw compose file
7. verify dstack base and compose-listed images against repository policy and Sigstore/Rekor expectations
8. block the request if any link in that chain fails

That is the end state teep needs: fail-closed verification of both the **boot image** and the **application payload**, with measurement baselines that update reliably when providers roll out infrastructure changes.

For Tinfoil V3 on TDX, teep still checks `MRSEAM` against the dstack list, and checks `MRTD` and `RTMR0` under `tee_boot_config` against the platform endorsements of the `tinfoilsh/cvmimage` release that the enclave names; `sigstore_code_verified` covers the code measurements. Dstack providers that adopt a similar Sigstore-based publication model would close the same gap.
