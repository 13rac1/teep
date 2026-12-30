# Dstack Integrity Chain: In-Band Discovery Gap

Dstack-based confidential inference providers do not publish complete,
authenticated reference measurements for their firmware, operating systems, and
hardware configurations. Without those references in the attestation flow,
infrastructure updates force customers to choose between blocking requests and
accepting machine software they cannot fully authenticate.

## The Problem

Hardware attestation proves what firmware, operating system, and virtual
hardware configuration a confidential machine booted, but a raw measurement alone
does not prove that the software is approved. Because the software inside the
confidential machine receives customer prompts, responses, and credentials in
plaintext, encrypting the connection does not protect data from an unapproved
lower stack.

Dstack-based providers do not publish authenticated reference measurements for
their boot chain and hardware profiles alongside attestation evidence. Requiring
clients to derive and pin measurements out of band avoids trusting the runtime
host to declare its own expected values, but public source builds alone cannot
predict deployment-specific virtual hardware profiles, and manual allowlists
block service on every routine infrastructure upgrade until operators obtain,
review, and update those lists. Relaxing the check restores service while
removing verification against compromised firmware or operating-system software.
Publishing signed, transparency-logged reference manifests from the build
pipeline meets the same independent-trust goal without forcing customers to
choose between outages and unverified lower-stack software.

Even without provider-published boot-chain baselines, a client running every
available check still verifies hardware authenticity, encrypted transport
binding, and consistency between the machine's runtime event log and its
declared application configuration. Application-image discovery has a separate
limitation; see [NEAR image provenance](near_image_provenance.md).

## Impact

Each security impact below identifies what is exposed, who can exploit the gap,
how the attack works, what limits the attack today, and where current controls
fall short.

### Accepting Unrecognized Machine Software

- **Exposure:** Customer prompts, responses, and credentials processed by the affected confidential machine, subject to the level of control gained over its firmware, operating system, or virtual hardware configuration.
- **Attacker:** A malicious operator or an attacker who controls deployed firmware, operating-system images, or virtual machine configuration.
- **Attack:** Deploy an unapproved firmware, kernel, or virtual hardware configuration while clients permit unrecognized boot-chain measurements to avoid upgrade breakage.
- **Current controls:** Operator-maintained measurement allowlists block unexpected boot-chain values when enforced. Hardware attestation and encrypted transport binding authenticate the hardware platform and connection.
- **Control gap:**
  - Clients have no provider-published, authenticated reference values for hardware configurations and boot-chain updates, so observing a new measurement does not distinguish a compromised stack from a routine upgrade.
  - Enforcing static allowlists without an authenticated update channel pressures operators to relax boot-chain checks to maintain availability.

### Deliberate Disruption of Verification References

- **Exposure:** Service availability for clients that enforce full boot-chain measurement verification before sending inference requests.
- **Attacker:** An attacker who can disrupt access to external software release artifacts or measurement reference sources.
- **Attack:** Block or interfere with client retrieval of the out-of-band release artifacts or reference values needed to verify a newly deployed machine configuration.
- **Current controls:** Locally cached or manually maintained allowlists allow clients to keep serving previously approved deployments.
- **Control gap:** Locally maintained lists cannot establish approval of an unfamiliar deployment, leaving clients unable to authenticate new infrastructure without an authenticated in-band reference channel.

### Operational Impact

- Routine infrastructure updates (new firmware, kernel builds, or hardware profiles) produce unfamiliar boot-chain measurements that cause strict clients to fail closed and interrupt service until operators obtain, review, and update local allowlists.
- Fleets with multiple hardware profiles require operators to track and maintain separate approved values for each deployment class, increasing operational fragility and maintenance overhead.
- Outages at external release hosts prevent operators from independently deriving updated reference measurements during rollouts.

---

## Technical Background

### TDX Measurement Registers

Intel TDX does not know what Docker Compose is. It does not pull container images, parse YAML, or orchestrate workloads. TDX does one narrower but critical job: it measures VM state and produces a hardware-signed quote containing those measurements.

The key registers are:

| Register | What it measures | What determines its value |
|----------|-----------------|--------------------------|
| `MRSEAM` | Intel TDX module identity | TDX module version and platform generation |
| `MRTD` | Virtual firmware (OVMF) image | Dstack OS image version and QEMU page-addition mode (8.x vs. 9.x+) |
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

Dstack's attestation model layers application-level bindings on top of TDX's hardware measurements. The upstream [dstack attestation guide](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/docs/attestation-tdx.md) and Phala's [Trust Center Technical Details](https://docs.phala.com/dstack/trust-center-technical) and [Verify the Platform](https://docs.phala.com/phala-cloud/attestation/verify-the-platform) documentation describe the intended verification chain:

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

Intel publishes `MRSEAM` hashes directly in its official TDX module release notes at [intel/confidential-computing.tdx.tdx-module](https://github.com/intel/confidential-computing.tdx.tdx-module/releases). Observed `MRSEAM` values in captured provider attestation data map to specific Intel releases:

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

Intel's release pages provide the complete list of `MRSEAM`-to-version mappings, so `MRSEAM` is determinable without provider cooperation. Tinfoil maintains per-platform `mr_seam` values in [`platform/policies.json`](https://github.com/tinfoilsh/cvmimage/blob/4fcf46f8f081660129329656f3d70c7430dac534/platform/policies.json) (`tinfoilsh/cvmimage`), which its Python verifier ([`src/tinfoil/verifier/_policy/tdx.py`](https://github.com/tinfoilsh/tinfoil-python/blob/9e96961215ac26083e97ee908451ec31691d6c60/src/tinfoil/verifier/_policy/tdx.py) and [`src/tinfoil/verifier/_quote/tdx/expectations.py`](https://github.com/tinfoilsh/tinfoil-python/blob/9e96961215ac26083e97ee908451ec31691d6c60/src/tinfoil/verifier/_quote/tdx/expectations.py)) checks from the signed platform-endorsements artifact rather than a hardcoded list.

#### MRTD: Deterministic Per Dstack Image Version

The captures before 2026-11-14 across neardirect, venice, and nanogpt (nearcloud) shared a single `MRTD` value:

```
b24d3b24e9e3c16012376b52362ca09856c4adecb709d5fac33addf1c47e193da075b125b6c364115771390a5461e217
```

This value appears in 34 GitHub repositories, including dstack's own verifier fixtures and the [Atlas aTLS library](https://github.com/concrete-security/atlas/tree/e4758ad0a5b2e838a737bd8706780dfa0a7c7287) production examples. Atlas's [`core/BOOTCHAIN-VERIFICATION.md`](https://github.com/concrete-security/atlas/blob/e4758ad0a5b2e838a737bd8706780dfa0a7c7287/core/BOOTCHAIN-VERIFICATION.md) documents that running `dstack-mr measure` against the **dstack-nvidia-0.5.4.1** release from [nearai/private-ml-sdk](https://github.com/nearai/private-ml-sdk/releases) produces this `MRTD`.

In [`dstack-mr`](https://github.com/Dstack-TEE/dstack/tree/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr), [`Tdvf::mrtd` and `Tdvf::compute_mrtd`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr/src/tdvf.rs#L330-L412) compute `MRTD` from the TDVF (OVMF) firmware sections and the QEMU page-addition order selected by [`Machine::versioned_options`](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr/src/machine.rs#L87-L110) (two-pass for QEMU 8.x, single-pass for QEMU 9.x+). `MRTD` does not depend on CPU count, memory size, or GPU configuration, so it is deterministic for a given dstack OS image version and QEMU page-addition mode, and must be re-derived when either the dstack image or that QEMU mode changes.

On 2026-11-14 no capture had this value: the NEAR and Venice dstack model CVMs had `df4d77c8…` (`dstack-nvidia-0.5.11` and `0.5.12`), and the gateways had `7fe60787…` (`dstack-0.5.12`). Since then NEAR has moved to `dstack-nvidia-0.5.15` (`MRTD` `e107136c…`). The NanoGPT model backends ran sek8s, not dstack (`MRTD` `261ce538…`).

#### RTMR0: Per-Deployment-Class (CPU/RAM/GPU Configuration)

The `RTMR0`–`RTMR2` tables below record the captures before 2026-11-14. On 2026-11-14 every NEAR and Venice dstack model CVM had the same three values: `RTMR0` `bc122d14…`, `RTMR1` `4ae60980…`, and `RTMR2` `bd67ab75…`.

`RTMR0` measures the virtual hardware configuration (vCPU count, memory size, PCI hole, GPU count, NVSwitch count, hotplug, QEMU version). The captures before 2026-11-14 showed three values:

| RTMR0 | Observed In |
|-------|-------------|
| `bc122d143ab76856...` | neardirect, nanogpt/glm-4.7, glm-5 |
| `6ffe4a2c12f07ecc...` | nanogpt/gemma-3-27b, glm-4.7-flash, gpt-oss-120b, and 3 more |
| `0cb94dba1a977341...` | venice, nanogpt/qwen3-30b |

Atlas's [`core/BOOTCHAIN-VERIFICATION.md`](https://github.com/concrete-security/atlas/blob/e4758ad0a5b2e838a737bd8706780dfa0a7c7287/core/BOOTCHAIN-VERIFICATION.md) explains that `RTMR0` varies with hardware configuration and must be computed per deployment class using `dstack-mr measure --cpu N --memory SIZE --num-gpus G ...`. Because providers do not publish the exact virtual hardware parameters of each deployment class, `RTMR0` cannot be derived from public build artifacts alone.

#### RTMR1: Per Kernel Version (2-3 Variants)

`RTMR1` measures the Linux kernel binary. The captures before 2026-11-14 showed three values:

| RTMR1 | Observed In |
|-------|-------------|
| `c0445b704e4c4813...` | neardirect, venice, most nanogpt models (7 captures) |
| `6e1afb7464ed0b94...` | nanogpt/gemma-3-27b, gpt-oss-20b, qwen2.5-vl (used in Atlas production examples) |
| `920eb831509b58bf...` | nanogpt/gpt-oss-120b only |

The multiple values indicate different dstack image builds or different kernel configurations across nearcloud's fleet. `RTMR1` is deterministic for a given dstack image and can be computed via `dstack-mr measure` from reproducible build artifacts.

#### RTMR2: Per Image

`RTMR2` measures the kernel command line, initrd, and rootfs. The captures before 2026-11-14 showed five values; the cause of that variation is not established. `RTMR2` can be computed with `dstack-mr measure` for a published dstack release (for example, `dstack-nvidia-0.5.15`), whereas a value from an unpublished image build cannot be derived externally.

#### RTMR3: Replayable from Event Log (Already Verified)

`RTMR3` is computed by the dstack runtime from the compose hash, instance ID, key provider, and other runtime events. A remote verifier can verify `RTMR3` in-band by replaying the supplied event log, so this register does not have a reference-value gap.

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

### Signed In-Band Measurement Manifest

To close the discovery gap without operator-maintained allowlists, providers should publish an immutable, signed, versioned measurement manifest in-band alongside their attestation or image metadata, bound to the same release lifecycle as the compose file and component image digests.

**Manifest contents.** Scope each manifest to a concrete deployment class — for example, a specific gateway or inference image version with a fixed CPU, RAM, and GPU profile — and include:

- provider name, environment, and deployment role (gateway, inference, or both)
- dstack OS or base-image version or source revision, together with reproducible build guidance or immutable references so verifiers can independently derive `MRTD` and `RTMR1`
- expected TDX module version and `MRSEAM`
- CPU count, memory size, and GPU configuration for the deployment class (which determine `RTMR0`)
- reference values for `MRTD`, `RTMR0`, `RTMR1`, and `RTMR2` for that deployment class
- expected event-log schema or version and any runtime identifiers needed to interpret `RTMR3`
- raw `app_compose` manifests (for both gateway and model CVMs where both exist) and the `app_compose` digest
- compose-listed image digests, repository identities, and provenance expectations
- issuance timestamp, validity period, and replacement version

**Authentication and delivery.** Publish the manifest using the same supply-chain model as container images:

1. sign the manifest with Sigstore
2. record it in Rekor
3. host it at a stable versioned location or API endpoint

Verifiers can then confirm that the expected provider identity issued the manifest, that the manifest has not been modified, and that its version matches the attested compose and image digests.

If Sigstore is not immediately practical, an intermediate step is serving a provider-signed JSON manifest (or per-deployment-class reference values) from a stable HTTPS endpoint with a pinned signing identity. Providers should also announce measurement changes before rolling out infrastructure updates so verifiers can pre-configure updated baselines.

#### Reference Implementation: Tinfoil V3

Tinfoil's V3 attestation format is an existing implementation of this signed in-band publication design. Tinfoil's `pri-build-action` GitHub Actions workflow computes expected measurement values for every deployment configuration and publishes them as a signed Sigstore bundle (a DSSE in-toto attestation with a `snp-tdx-multiplatform/v1` predicate) in the Rekor transparency log.

Verifiers fetch the Sigstore bundle for the deployment's GitHub repository and tag, verify the DSSE signature against the Sigstore root of trust (Fulcio certificate, SCT, and transparency log entry), extract the measurement predicate, and compare every register value against the hardware attestation report. When the matching bundle is available and verifies, this closes the boot-measurement publication issues described in [The Problem](#the-problem):

1. **No silent breakage.** Infrastructure changes that produce new measurements produce new bundles in the same build pipeline, preventing silent baseline drift.
2. **No safety/availability trade-off.** The Sigstore bundle is the canonical source of truth, allowing verifiers to enforce exact register matches without manual pinning or relaxed boot-chain policies.
3. **Cryptographic distinction between upgrades and compromises.** Fulcio OIDC binds each bundle to a specific GitHub repository, workflow, and tag. A compromised lower stack produces measurements that match no published bundle.

Alongside the per-deployment code measurement bundle, Tinfoil publishes signed platform endorsements (from `tinfoilsh/cvmimage`) that `tinfoil-python` at `9e969612` reads for platform values (`MRSEAM`, `MRTD`, and `RTMR0`), as well as a separate Sigstore-attested hardware measurements registry ([tinfoilsh/hardware-measurements](https://github.com/tinfoilsh/hardware-measurements/tree/a1f3a8fbe5c74ee72a796ce82c9865b95b5f6e0e)) containing expected `MRTD` and `RTMR0` values per platform. Because each Tinfoil bundle is scoped to a specific deployment configuration, changing the hardware profile produces a new bundle rather than forcing operators to maintain multiple `RTMR0` pins per fleet.

### Interim Verifier-Operator Controls

Until providers publish signed in-band manifests, verifier operators can reduce exposure using out-of-band baselines, accepting the operational burden across infrastructure updates:

- **Pin `MRSEAM` from Intel releases:** Allow the set of non-deprecated Intel TDX module 1.5.x and 2.0.x values from Intel's release notes without provider cooperation.
- **Derive `MRTD`, `RTMR1`, and published `RTMR2` from reproducible builds:** Compute these registers with `dstack-mr` from dstack release artifacts and re-derive them when the provider updates the dstack image.
- **Pin observed `RTMR0`–`RTMR2` for drift detection:** Where hardware parameters or image builds are unpublished, pin observed values per deployment class. Observed pins detect unexpected changes but do not independently authenticate hardware configurations without provider-published specifications.
- **Keep compose binding paired with boot-chain checks:** Treat compose binding as necessary but insufficient on its own, and migrate from manual allowlists to signed in-band manifests as soon as providers publish them.

### Rollout Sequence

| Stage | Provider Action | Verifier Action | Residual Limitation |
|-------|----------------|----------------|---------------------|
| **Interim (today)** | Announce measurement changes before rollout; publish reproducible build references | Pin `MRSEAM` (Intel), `MRTD`/`RTMR1` (reproducible builds), and observed `RTMR0`/`RTMR2` | Fragile across upgrades; observed `RTMR0` is not independently verifiable |
| **Intermediate** | Serve per-deployment-class reference values at a stable HTTPS endpoint (ideally provider-signed) | Fetch baselines from the pinned provider endpoint | Relies on HTTPS and key pinning rather than transparency-logged provenance |
| **Target** | Publish Sigstore/Rekor-signed measurement manifests per deployment class (as in Tinfoil V3) | Verify manifest signatures and enforce exact register matches | Requires manifest availability at verification time |

---

## References

### Source Code and Repositories

- **Intel TDX Module releases:** [intel/confidential-computing.tdx.tdx-module](https://github.com/intel/confidential-computing.tdx.tdx-module/releases) (GitHub releases with `MRSEAM` hashes)
- **Tinfoil Python verifier and platform policies:** [tinfoilsh/tinfoil-python](https://github.com/tinfoilsh/tinfoil-python/blob/9e96961215ac26083e97ee908451ec31691d6c60/src/tinfoil/verifier/_policy/tdx.py) (`TDXPolicy.mr_seam` verification) and [tinfoilsh/cvmimage](https://github.com/tinfoilsh/cvmimage/blob/4fcf46f8f081660129329656f3d70c7430dac534/platform/policies.json) (`platform/policies.json` per-platform `mr_seam` values)
- **Tinfoil hardware measurements registry:** [tinfoilsh/hardware-measurements](https://github.com/tinfoilsh/hardware-measurements/tree/a1f3a8fbe5c74ee72a796ce82c9865b95b5f6e0e) (Sigstore-attested `MRTD` and `RTMR0` registry; `tinfoil-python` at `9e969612` reads platform values from `cvmimage` platform endorsements instead)
- **dstack reproducible builds:** [Dstack-TEE/meta-dstack](https://github.com/Dstack-TEE/meta-dstack) and [nearai/private-ml-sdk](https://github.com/nearai/private-ml-sdk/releases)
- **dstack measurement calculator:** [`dstack/dstack-mr`](https://github.com/Dstack-TEE/dstack/tree/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr) in `Dstack-TEE/dstack`
- **Atlas aTLS library:** [concrete-security/atlas](https://github.com/concrete-security/atlas/blob/e4758ad0a5b2e838a737bd8706780dfa0a7c7287/core/BOOTCHAIN-VERIFICATION.md) (`core/BOOTCHAIN-VERIFICATION.md`, production measurement examples)

### Documentation and Related Reports

- **dstack attestation guide:** [docs/attestation-tdx.md](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/docs/attestation-tdx.md) (formerly `attestation.md`)
- **dstack attestation tutorial:** [docs/tutorials/attestation-verification.md](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/docs/tutorials/attestation-verification.md)
- **Phala attestation docs:** [Phala-Network/phala-docs](https://github.com/Phala-Network/phala-docs) (attestation fields reference)
- **Phala Trust Center:** [Trust Center Technical Details](https://docs.phala.com/dstack/trust-center-technical) and [Verify the Platform](https://docs.phala.com/phala-cloud/attestation/verify-the-platform)
- **Application-image evidence and sources:** [NEAR image provenance](near_image_provenance.md) and [NEAR provider reference](../providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest)

---

## Teep Status

Replaying the [Venice dstack fixture](../../internal/integration/testdata/venice_december/dstack/)
in [venice_december_test.go](../../internal/integration/venice_december_test.go)
with its supplemental compose sources passes `tee_boot_config`,
`tee_reportdata_binding`, `response_schema`, and all three compose-manager
factors under default policy. Four allowed failures remain:
`tee_hardware_config` (RTMR0 absent from policy), `cpu_id_registry`,
[CPU and GPU association](gpu_cpu_binding.md#teep-status) (`cpu_gpu_chain`),
and [loaded weights](model_weights.md#teep-status) (`measured_model_weights`).
Teep skips `tls_key_binding` because Venice does not bind the relay TLS
certificate to the quote.

### Current Enforcement

When a provider supplies a quote, event log, and compose manifest, teep can check the boot chain and bind the supplied runtime configuration:

- verify the TDX quote structure and PCS collateral
- verify caller binding through `REPORTDATA` where the provider-specific protocol supports it
- check `MRSEAM` and `MRTD` against allowlists under `tee_measurement` (`MRSEAM` values come from Intel — see [#139](https://github.com/13rac1/teep/issues/139); `MRTD` values come from dstack)
- check `RTMR0` under `tee_hardware_config` and `RTMR1`–`RTMR2` under `tee_boot_config`
- verify `MRCONFIGID` against the published compose manifest (`compose_binding`)
- replay the event log and check `RTMR3` consistency (`event_log_integrity`)
- check the gateway's `MRSEAM` and `MRTD` under `gateway_tee_measurement`, and its `RTMR0`–`RTMR2` under `gateway_tee_hardware_config` and `gateway_tee_boot_config` (NEAR Cloud and the ACI/1 providers)

teep ships default allowlists: `MRSEAM` and `MRTD` in `internal/attestation/dstack_defaults.go`, and `RTMR0`–`RTMR2` per provider in `internal/provider/{neardirect,nearcloud,venice,nanogpt}/policy.go` (see [Measurement Allowlists](../measurement_allowlists.md)). For `MRTD`, `dstackMRTDAllow` (`internal/attestation/dstack_defaults.go:34-43`) holds four dstack-nvidia model CVM values (`b24d3b24…` for `0.5.4.1`, `f06dfda6…` for `0.5.5`, `df4d77c8…` for `0.5.11`/`0.5.12`, and `e107136c…` for `0.5.15`) shared by every dstack provider, and `DstackGatewayMeasurementPolicy` adds the gateway values (`7fe60787…` for `dstack-0.5.12`, `20038376…` for `dstack-0.5.15` and `2a674327…` for `dstack-0.6.7`) only for gateways. The NearCloud gateway list has `RTMR0`–`RTMR2` values; the list for the ACI/1 gateways has the `RTMR1` and `RTMR2` values of the reproduced release images and no `RTMR0` (`aci.GatewayMeasurementPolicy`). Whether a failure blocks comes from each provider's default `allow_fail` list:

- `compose_binding` and `event_log_integrity` are enforced for neardirect, nearcloud and venice (dstack), and allowed for nanogpt and phalacloud.
- `tee_measurement` is enforced for venice (dstack), and allowed for neardirect, nearcloud, nanogpt and phalacloud.
- `tee_hardware_config` and `tee_boot_config` are allowed for every dstack provider. On 2026-11-14 they failed without blocking: `tee_boot_config` on every NEAR and Venice dstack report, and `tee_hardware_config` on every Venice dstack report. NEAR and Venice include the [reproduced GPU release measurements](../measurement_allowlists.md#mrtd--virtual-firmware-image) for RTMR1 and RTMR2 of `dstack-nvidia-0.5.15`. The December Venice RTMR0 still fails the hardware policy.
- `gateway_tee_measurement` is allowed for nearcloud and for the ACI/1 providers.

Boot-chain checks use the effective measurement policy. NearDirect and NearCloud
report `tee_measurement` failures without blocking requests by default, even
when operators configure custom lists. To enforce the check, omit the factor
from the effective `allow_fail` list. NearCloud applies the same rule to
`gateway_tee_measurement`. Approval of application images requires separate
publisher evidence for the bound compose.

Operators can reproduce boot measurements from published release images.
The provider still supplies deployment parameters and identifies the active
configuration. A matching quote does not establish that the operator approved
that configuration. Values from `teep verify --update-config` require an
independent check before approval.

### Policy Configuration and Report Metadata

TOML allowlist syntax (`[providers.<name>.policy]` replacing defaults per field, `[policy]` replacing defaults for providers without their own list, Chutes included), default pin tables, and `teep verify --update-config` usage are maintained in [Measurement Allowlists](../measurement_allowlists.md). Note that `mergeObserved` (`internal/config/update.go:113-125`) adds observed values to the provider's existing configured lists (`addUnique`) and does not copy the compiled defaults: on 2026-11-14 `neardirect` served two `MRSEAM` values (`489e585f` and `7bf06328`), so a list built from one report fails `tee_measurement` on instances serving the other value (blocking only if the effective `allow_fail` list omits the factor).

`buildMetadata` in `report.go` stores the full hex values of `mrseam`, `mrtd`, and `rtmr0`–`rtmr3` in the JSON report at `GET /v1/tee/report` (`teep verify` text output omits them; `--update-config` writes `mrseam`, `mrtd`, and `rtmr0`–`rtmr2` to config, while `mergeObserved` omits `rtmr3`).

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

For Tinfoil V3 on TDX, teep still checks `MRSEAM` against the dstack list, and checks `MRTD` and `RTMR0` under `tee_boot_config` against Tinfoil's hardware-measurements registry (`internal/provider/tinfoil/measurements.go:27`); `sigstore_code_verified` covers the code measurements. Dstack providers that adopt a similar Sigstore-based publication model would close the same gap.
