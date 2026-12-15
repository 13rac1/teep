# Sek8s Integrity Chain — Chutes Provider

Chutes runs inference inside Intel TDX confidential virtual machines using a custom Kubernetes stack (`sek8s`) that keeps application-layer verification entirely on the server side. Remote clients can verify hardware and boot measurements, but cannot independently verify container images, model weights, runtime integrity, or boot enforcement from the evidence API.

## The Problem

Chutes splits trust between two layers: hardware and boot measurements signed by the Intel TDX platform, and application-layer controls enforced by Chutes' own validator infrastructure. Only the hardware layer produces evidence in the client-facing API. The application layer — which determines what software runs inside the confidential VM and which model weights are loaded — is verified exclusively by Chutes' own servers.

The current design prevents untrusted hosts from booting modified VMs and supports dynamic Kubernetes scheduling without static deployment manifests, at the cost of the gaps below: every client must trust the validator's configuration, keys, and enforcement code without independent proof, so a compromised validator or misconfigured admission policy can run unauthorized software or altered weights inside an otherwise attested VM. Exposing the container digests, runtime event logs, and filesystem manifests that the platform already collects lets clients verify the running workload while preserving server-side boot enforcement.

Unlike confidential-computing deployments that bind a deployment manifest into hardware measurements and expose container image digests and build provenance to clients, Chutes leaves two broad areas unverifiable by remote users:

- **Validator-side-only supply-chain checks:** Container image admission and model weight integrity run on Chutes' own servers, with no image digests, signing metadata, or weight hashes exposed in the client-facing evidence API.
- **Unexposed boot, hardware, and runtime enforcement:** Clients cannot independently verify encrypted-disk boot enforcement, post-boot runtime attestation, GPU-to-deployment-class binding, or the documented filesystem manifest.

When a client runs every check available today, it proves that the instance runs on genuine, non-debug Intel TDX hardware with expected firmware and boot measurements, and that the hardware quote binds the client's challenge and the instance's encryption key. Everything above the boot layer remains a trust assumption in Chutes' server-side controls.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Exposure | Fix |
| --- | --- | --- |
| [Gap 1: Container image identity](#gap-1-container-image-identity-not-exposed) | Unauthorized containers run undetected inside attested VM | [Expose container image digests and signing metadata](#evidence-api-enrichment-chutes) |
| [Gap 2: Model weight identity](#gap-2-model-weight-identity-not-verifiable) | Altered or substituted weights serve requests undetected | [Bind model identity and weight hashes to runtime attestation](#model-weight-authentication-chutes) ([details](model_weights.md)) |
| [Gap 3: Encrypted-disk boot enforcement](#gap-3-encrypted-disk-boot-enforcement-not-verifiable) | Disk-key leak or poisoned reference list boots substituted stack | [Reproduce reference measurements from source](#independent-measurement-reproduction-verifiers-and-chutes); [expose boot provenance](#evidence-api-enrichment-chutes) |
| [Gap 4: Runtime attestation](#gap-4-runtime-attestation-not-exposed) | Post-boot file or process tampering goes undetected | [Expose runtime event log and runtime attestation evidence](#evidence-api-enrichment-chutes) |
| [Gap 5: GPU-to-measurement binding](#gap-5-gpu-to-measurement-binding-not-verifiable) | Unexpected GPU count or class despite valid GPU quotes | [Expose deployment-class ID and hardware-bound GPU inventory check](#evidence-api-enrichment-chutes) |
| [Gap 6: Documented filesystem manifest](#gap-6-documented-filesystem-manifest-not-exposed) | Docs claim full manifest verification that API omits | [Expose signed filesystem manifest tied to hardware-signed runtime log](#evidence-api-enrichment-chutes) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Security Impact

#### Gap 1: Container Image Identity Not Exposed

- **Exposure:** Full plaintext prompts, responses, and execution control inside an unauthorized container running in an otherwise hardware-attested VM.
- **Attacker:** The provider operator, an attacker who compromises the container signing key, or an attacker who misconfigures or bypasses the in-VM image admission control.
- **Attack:** Schedule an unauthorized or modified container image inside a VM whose hardware and boot measurements remain valid.
- **Current controls:** Boot-time hardware measurements verify the VM firmware and base operating-system stack, and the provider runs an in-VM image admission check before starting containers.
- **Control gap:** The evidence API omits container image digests, signatures, and supply-chain provenance, so remote clients cannot verify which containers are running or confirm that image admission enforcement is active.

#### Gap 2: Model Weight Identity Not Verifiable

- **Exposure:** Prompts served by substituted, modified, or downgraded model weights while hardware attestation passes.
- **Attacker:** The provider operator, a host operator, or an attacker able to alter model loading inside the VM.
- **Attack:** Load different model weights or a different model revision into GPU memory after the base VM boots.
- **Current controls:** Hardware memory isolation blocks external tampering with VM and GPU memory, boot measurements verify the initial base stack, and in-container runtime controls restrict outbound access and interactive attachment.
- **Control gap:**
  - Server-side weight verification explicitly excludes TEE instances, and per-token output verification is not enforced for TEE workloads.
  - A time-of-check-to-time-of-use gap exists between boot-time verification of the base stack and runtime loading of model weights into GPU memory, with no client-verifiable cryptographic binding to the loaded weights.

#### Gap 3: Encrypted-Disk Boot Enforcement Not Verifiable

- **Exposure:** Full compromise of the guest software stack (and therefore all plaintext prompts, responses, and in-VM controls) inside a VM that still produces a valid hardware quote.
- **Attacker:** The provider operator, an attacker who obtains the disk decryption passphrase, or an attacker who compromises the validator service or its reference measurement configuration.
- **Attack:** Release the disk decryption key without complete measurement checks, or poison or desynchronize the reference measurement list so a substituted guest image passes boot validation and decrypts its root filesystem.
- **Current controls:** Remote clients can pin observed firmware and boot measurements locally, and the provider's validator checks measurements before releasing the disk key.
- **Control gap:**
  - Clients cannot independently verify that encrypted-disk boot enforcement was applied or that the key was withheld from non-matching VMs.
  - Reference measurements are maintained by the provider rather than independently reproduced from source, so a poisoned or stale reference list compromises all downstream in-VM controls.

#### Gap 4: Runtime Attestation Not Exposed

- **Exposure:** Post-boot tampering with files, libraries, or processes inside a running VM without client detection.
- **Attacker:** The provider operator, or an attacker who achieves code execution inside a VM after boot.
- **Attack:** Alter runtime files or processes after initial boot, or disable server-side re-attestation so diverged VMs continue serving traffic.
- **Current controls:** Hardware memory isolation protects the VM from external host tampering, and the provider states that it performs server-side runtime re-attestation.
- **Control gap:** The evidence API omits runtime event logs and runtime measurement records, so clients cannot replay runtime measurements or verify that the provider revokes VMs whose runtime state diverges.

#### Gap 5: GPU-to-Measurement Binding Not Verifiable

- **Exposure:** Inference served on an unexpected GPU count or hardware class that does not match the declared deployment configuration.
- **Attacker:** The provider operator or a host operator.
- **Attack:** Pair a VM with a different GPU inventory than its deployment class expects, or bypass the validator's GPU-to-deployment-class check while presenting valid individual GPU attestation reports.
- **Current controls:** Remote clients can independently verify each GPU's cryptographic signature and hardware attestation report.
- **Control gap:** Clients cannot verify that the provider's validator enforced the expected GPU count and hardware-class binding against the VM's boot measurements.

#### Gap 6: Documented Filesystem Manifest Not Exposed

- **Exposure:** Unverified application binaries, libraries, and model files (compounding Gaps 1, 2, and 4) while users rely on published documentation claiming full filesystem manifest verification.
- **Attacker:** The provider operator, or an attacker who modifies files, libraries, or model artifacts inside the VM.
- **Attack:** Serve modified software or model files without external detection because clients cannot obtain or check the documented filesystem manifest.
- **Current controls:** Boot-time firmware and kernel measurements authenticate the initial base image.
- **Control gap:** Although published security documentation states that anyone can query a signed manifest of every file on the filesystem, the evidence API does not expose that manifest or the runtime event log required to verify it against the hardware quote.

**Secondary exposure (signed evidence wrapper does not substitute for key-bound quote freshness):** Each evidence entry wraps the hardware quote, GPU evidence, and request nonce in a signed body verifiable against the entry's quote-bound TLS certificate public key (see Detailed Gap Analysis below). On direct connections, freshness rests on the hardware quote's nonce-and-key hash and the matching GPU attestation nonce; when a relay omits the machine's encryption public key, clients cannot verify hardware quote or GPU nonce binding even if they verify the signed wrapper (see [NanoGPT Chutes Evidence](nanogpt_chutes_evidence.md)).

### Operational Impact

- **Verification asymmetry across providers:** Security-conscious consumers evaluating multiple confidential inference providers must accept substantially broader trust assumptions on Chutes than on providers that expose deployment manifests, container image digests, event logs, and supply-chain provenance.
- **Audit burden:** Because application-layer evidence is not client-verifiable, auditing a Chutes deployment requires direct access to Chutes' infrastructure, source code, and operational practices rather than independent client-side verification.
- **Pinning maintenance on image updates:** Without an independent build-to-measurement reproduction pipeline, consumers who pin observed boot measurements face breakage whenever Chutes updates its VM images and must rely on provider-published or observed values to update pins.

---

## Technical Background

### Sek8s Architecture

Chutes does not use dstack. It runs **sek8s**, a custom Kubernetes distribution, inside Intel TDX confidential VMs. Instead of binding a Docker Compose hash into `MRCONFIGID`, Chutes LUKS-encrypts the guest root filesystem and controls disk decryption on full measurement verification by the Chutes validator (`chutes-api`). Container images in the `chutes` namespace are then required to pass a cosign admission controller running inside the already-measured TEE (other namespaces verify only images that have an enabled cosign configuration).

### TDX Register Usage in Sek8s

Sek8s uses standard Intel TDX registers, but the measurements reflect a different guest stack than dstack:

| Register | What sek8s measures | Determinism notes |
| --- | --- | --- |
| **MRSEAM** | Intel TDX module identity | Same Intel values as dstack; shared across all TDX providers |
| **MRTD** | sek8s virtual firmware (OVMF) image | Deterministic per firmware version; different from dstack OVMF |
| **RTMR0** | ACPI tables, early boot firmware | Fixed per hardware topology (memory size, CPU/NUMA layout, PCIe/GPU BAR windows); computed offline from the same launch definitions used by `chutes-cvm` ([`tdx-measurement-verification.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/specs/tdx-measurement-verification.md#L28-L57)) |
| **RTMR1** | Kernel and boot chain | Deterministic per sek8s image version (shared across hardware topologies) |
| **RTMR2** | Initramfs (carrying the RTMR3 hash manifest) and kernel command line | Deterministic per sek8s image version (shared across hardware topologies) |
| **RTMR3** | Boot-time measured root filesystem (`/etc/tee-measure.conf`), plus any runtime IMA extensions | Zero in boot quotes before `rootfs-measure`; deterministic per sek8s image version immediately after boot-time `rootfs-measure`, and extended further at runtime where IMA measurement into RTMR3 is active |
| **MRCONFIGID** | **Not used** | Sek8s does not bind a compose manifest or any configuration hash here |
| **REPORTDATA** | Nonce + key binding | Two different formats for server-side and client-side attestation |

Measurement computation uses Intel's `tdx-measure` tool with boot artifacts extracted during the sek8s build process. Reference values are maintained in a Kubernetes ConfigMap (`tee_measurements.yaml`) loaded by `chutes-api`.

### Chutes Security Architecture — Additional Components

Source: [Chutes Security/Integrity documentation](https://chutes.ai/docs/core-concepts/security-architecture)

Chutes documents several additional security layers beyond TEE attestation. Most are **closed-source, validator-side-only** mechanisms:

| Component | Purpose | Available to clients? |
| --- | --- | --- |
| **chutes-aegis.so** | Runtime security: network access control, filesystem encryption, `LD_PRELOAD` integrity, DNS verification, pod intrusion prevention (intentional segfault on exec/attach) | No. Runs inside the chute container; its enforcement is not attestable externally. |
| **Chutes Secure Filesystem Validation** | Challenge-response filesystem integrity using random digest seeds | No. Validator-miner protocol only. |
| **cllmv** (Chutes LLM Verification) | Per-token verification hashes binding output to model+revision | No. Closed-source algorithm, session key not available. |
| **Environment Dump** | Comprehensive environment snapshot (env vars, kernel, Python modules) | No. Validator-miner protocol only. |
| **Python Code Inspection** | Static analysis of Python bytecode for overrides and logic bombs | No. Validator-side only. |
| **GPU Attestation (graval)** | Proof of Consecutive VRAM Work via matrix multiplications | No. Uses a separate challenge-response protocol not exposed to clients. |
| **forge** (image builder) | Source-of-truth for filesystem and bytecode baselines, cosign signing | No. Build-time only; in-TEE admission controller requires cosign verification in the `chutes` namespace. |

### IMA (Integrity Measurement Architecture)

The Chutes security documentation states that the Linux kernel's IMA generates a signed manifest of every file on the filesystem, and that this manifest is included in the attestation report's measurements. The documentation further claims:

> "For any chute running on the network, at any time, anyone will be able to query: [...] The Full Software Manifest: We use the Integrity Measurement Architecture (IMA) of the Linux kernel to generate a signed manifest of every single file, library, and package on the filesystem."

However, the current Chutes evidence API does **not** expose IMA manifests or RTMR3 event logs to clients.

---

## Verification Surface

A remote verifier receives a standard Intel TDX quote and NVIDIA GPU SPDM evidence from the Chutes evidence API. The following properties can be independently verified and enforced today:

### MRSEAM — Intel TDX module identity

Intel TDX module MRSEAM values are platform constants at the TDX module level. A remote verifier can enforce an allowlist of known Intel TDX module hashes covering the module versions deployed across the sek8s fleet.

**Enforcement status:** Enforceable (platform constants).

### MRTD — Virtual firmware image

Sek8s uses its own OVMF build, distinct from dstack. The MRTD value is deterministic per sek8s firmware version and can be pinned once reference values are obtained.

**Enforcement status:** Enforceable with pinned reference values.

### RTMR0 — Hardware and boot policy configuration

Sek8s fixes VM topology parameters (guest memory size, CPU/NUMA layout, and PCIe/GPU BAR windows) to make RTMR0 deterministic per hardware topology, as documented in [`chutesai/sek8s/docs/specs/tdx-measurement-verification.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/specs/tdx-measurement-verification.md#L28-L57).

**Enforcement status:** Enforceable per hardware topology with pinned reference values.

### RTMR1 and RTMR2 — Kernel, initramfs, and command line

RTMR1 (kernel and boot chain) and RTMR2 (initramfs carrying the RTMR3 hash manifest, plus kernel command line) are deterministic per sek8s image version and shared across hardware topologies ([`docs/reproducing-measurements.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/reproducing-measurements.md#L159-L166)). Values change when Chutes updates the sek8s image.

**Enforcement status:** Enforceable per image build and deployment class with pinned reference values.

### REPORTDATA and GPU nonce binding

The client-facing TDX quote binds the client-generated nonce and the instance's ML-KEM-768 public key (obtained from the instances endpoint):

```
REPORTDATA[0:32] = SHA256(nonce_hex + e2e_pubkey_base64)
```

A remote verifier recomputes this digest from its own nonce and the instance public key and compares it in constant time against `REPORTDATA[0:32]`. The GPU SPDM evidence uses the same `SHA256(nonce_hex + e2e_pubkey_base64)` digest as its SPDM requester nonce, binding both CPU and GPU freshness to the client challenge and instance key.

**Enforcement status:** Enforceable on direct Chutes connections and sessions that supply the instance key.

### Platform collateral, debug flags, and GPU attestation

Remote verifiers can also independently check:

- **TDX debug disabled:** The quote's debug attribute bit is unset.
- **Intel DCAP collateral:** The PCK certificate chain, CRLs, and collateral signatures verify against Intel's root of trust.
- **TCB freshness:** The platform TCB level is current.
- **NVIDIA GPU SPDM and NRAS:** Each GPU's SPDM certificate chain and signature verify locally, and the evidence verifies through NVIDIA's Remote Attestation Service (NRAS).

**Enforcement status:** Enforceable.

### Server-side-only security mechanisms

Chutes implements several server-side controls that are **not client-verifiable** but form part of the provider's security architecture:

- **LUKS boot enforcement:** The `chutes-api` validator releases the LUKS decryption key only after verifying MRTD and all RTMRs against its reference `TeeMeasurementConfig`. If measurements fail, the VM cannot decrypt its root filesystem and cannot boot.
- **Cosign admission controller:** A Kubernetes admission webhook ([`CosignValidator._get_rules_for_context`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/sek8s/sek8s/validators/cosign.py#L135-L151), delegating to `CosignClient` in [`src/sek8s/sek8s/clients/cosign.py`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/sek8s/sek8s/clients/cosign.py#L76)) inside the TEE requires cosign signature verification for container images in the `chutes` namespace before allowing pod scheduling; in other namespaces it verifies only images that have an enabled cosign configuration. The Chutes build system (`forge`) signs images during the build process.
- **Runtime re-attestation:** After boot-time `rootfs-measure` initializes RTMR3 from `/etc/tee-measure.conf`, Chutes performs runtime re-attestation using RTMR3 and IMA measurements, verified server-side by `chutes-api`.

The evidence gaps for these mechanisms are analyzed in Detailed Gap Analysis below.

### Comparison with Dstack

| Property | Dstack | Sek8s (Chutes) |
| --- | --- | --- |
| Firmware identity | MRTD (OVMF, shared across dstack providers) | MRTD (sek8s OVMF, distinct from dstack) |
| App-layer binding | `MRCONFIGID` = `0x01 \|\| SHA256(compose)` | Not used; cosign admission inside TEE |
| Container image verification | Client inspects compose image digests + Sigstore/Rekor | Validator-side only; not visible to clients |
| Event log | Exposed; client replays RTMR3 | Not exposed to clients |
| Boot enforcement | None; host launches VM regardless | LUKS key withheld until measurements verified |
| Supply chain visibility | Full (compose + image digests + Rekor) | None (trust the in-TEE cosign admission controller, required in `chutes` namespace) |
| Model weight verification | Not applicable (no model-specific attestation) | Watchtower (non-TEE only) + cllmv (non-TEE enforced); neither available to clients. See [Model Weights Attestation](model_weights.md) |
| Per-token output binding | Not applicable | cllmv: closed-source, TEE-exempt, not client-verifiable. See [Model Weights Attestation](model_weights.md) |

Dstack gives remote verifiers a broader independent verification surface (compose binding, image digests, event log replay), while sek8s gives the validator stronger boot-time enforcement (LUKS boot enforcement prevents non-compliant VMs from starting) at the cost of requiring trust in the validator's implementation.

---

## Detailed Gap Analysis

### Application and Model Supply Chain Gaps

#### Gap 1: Container image identity not exposed to clients

Chutes requires cosign verification for container images in the `chutes` namespace via an admission controller running inside the TEE ([`CosignValidator._get_rules_for_context`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/sek8s/sek8s/validators/cosign.py#L135-L151)), with images signed by `forge` at build time; other namespaces verify only images that have an enabled cosign configuration. The attestation evidence returned to clients does **not** include container image digests, cosign signatures, or any supply-chain metadata.

Unlike dstack providers where compose-listed image digests can be inspected and checked against Sigstore/Rekor provenance, remote clients have zero visibility into which containers are running on a Chutes sek8s node and cannot verify that the cosign admission webhook is deployed and enforcing.

#### Gap 2: Model weight identity not verifiable

Chutes has two mechanisms for verifying model weights, neither of which is available to external clients:

1. **Watchtower weight verification** (server-side filesystem probing) — explicitly excludes TEE instances.
2. **cllmv per-token verification** (closed-source inference-time hashing) — not enforced for TEE chutes.

For TEE instances, model weight integrity relies on the boot chain and cosign admission controller rather than runtime verification. A time-of-check-to-time-of-use gap remains: the boot chain verifies the base software stack at boot, but does not continuously prove that the inference engine loaded the expected model revision from HuggingFace into VRAM. TEE memory isolation and `chutes-aegis.so` (which blocks outbound network access and pod exec/attach) mitigate external interference, but do not provide cryptographic proof of the loaded weights. Both mechanisms are analyzed in detail in [Model Weights Attestation](model_weights.md).

### Boot, Hardware, and Runtime Attestation Gaps

#### Gap 3: LUKS boot enforcement not independently verifiable

LUKS boot enforcement is a server-side control implemented by `chutes-api`, which checks MRTD and RTMRs against the `tee_measurements.yaml` ConfigMap before releasing the root-filesystem decryption passphrase. Remote clients receive no evidence that LUKS boot enforcement was applied, that `chutes-api` withheld the key from non-matching VMs, or that the passphrase has not leaked.

Reference measurement integrity also rests on `tee_measurements.yaml`: if the ConfigMap contains a malicious measurement set or falls out of sync with production images, LUKS boot enforcement and validator measurement checks pass for the wrong sek8s image. Observer-pinned client measurements inherit this trust assumption unless measurements are independently reproduced from source.

#### Gap 4: Runtime attestation (RTMR3) not exposed to clients

Neither the boot-time `rootfs-measure` event log nor any runtime IMA extensions to RTMR3 are exposed in the client-facing evidence API. RTMR3 and IMA verification, along with any resulting revocation of diverged VMs, occur exclusively server-side in `chutes-api`. Remote verifiers cannot replay or verify RTMR3.

#### Gap 5: GPU-to-measurement binding not independently verifiable

Chutes' `TeeMeasurementConfig` includes `expected_gpus` and `gpu_count` fields, allowing the validator to reject a VM whose GPU inventory does not match the expected deployment class. Remote verifiers can verify each GPU's SPDM certificate chain and signature locally and through NVIDIA's NRAS service, but cannot verify that the Chutes validator applied the GPU-to-measurement binding or checked the expected GPU count for the deployment class.

#### Gap 6: IMA manifest not exposed despite documentation claims

The Chutes security documentation claims clients can query a full software manifest via IMA, but the current evidence API does not expose IMA manifests or RTMR3 event logs. If implemented as documented, cross-referencing IMA file measurements against RTMR3 values in the TDX quote would enable independent client verification of model weight file hashes, container image digests, and library versions.

### Evidence Envelope Integrity: `attested_body` Signature and Relay Key Omission

Each entry of the Chutes evidence response contains `tee_type`, `signature`, `certificate`, and `attested_body` (base64-encoded JSON carrying the TDX quote, GPU evidence, and request nonce). In [`chutesai/chutes-api/api/server/schemas.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/schemas.py#L68-L75) (`TeeInstanceEvidence`), `signature` is an RSA-PKCS1v15-SHA256 signature of `attested_body` signed with the host TLS private key and verifiable against the entry's quote-bound `certificate` public key (`REPORTDATA[32:64]` binds `SHA-256(cert SPKI)`).

On direct Chutes connections and in Phala Cloud attested sessions, freshness rests on the hardware-signed `REPORTDATA[0:32]` binding (`SHA256(nonce_hex + e2e_pubkey_base64)`) and the matching GPU SPDM requester nonce. When a relay forwards Chutes evidence without the instance's `e2e_pubkey` — as observed on NanoGPT — remote verifiers cannot recompute `REPORTDATA[0:32]` or the GPU requester nonce, so hardware quote and GPU nonce binding cannot be verified (see [NanoGPT Chutes Evidence](nanogpt_chutes_evidence.md)).

---

## Remediation

### Evidence API Enrichment (Chutes)

Chutes should extend its client-facing evidence API with the following fields:

1. **IMA manifest and RTMR3 event log** (highest priority): Expose the signed IMA manifest and RTMR3 event log described in Chutes' security documentation. Cross-referencing IMA file hashes against RTMR3 in the TDX quote enables independent client verification of model weight files, container image digests, and runtime libraries. Addresses Gaps 4 and 6, and partially addresses Gaps 1 and 2.
2. **Container image digests**: Include running container image digests and cosign signature metadata so remote verifiers can run independent supply-chain checks. Addresses Gap 1.
3. **Model identity metadata**: Include the HuggingFace model name and exact revision hash loaded on the instance. Even before full weight-hash binding is available, declared model identity provides a baseline check. Partially addresses Gap 2.
4. **`TeeMeasurementConfig` deployment-class identifier**: Include the matched deployment-class version string and expected GPU inventory metadata so remote verifiers can correlate the TDX quote and GPU evidence to a declared configuration. Addresses Gap 5.
5. **Forward per-instance `e2e_pubkey` (Relays)**: Relays forwarding Chutes evidence must also forward each instance's `e2e_pubkey` so clients can verify `REPORTDATA[0:32]` and the GPU SPDM requester nonce (see [NanoGPT Chutes Evidence](nanogpt_chutes_evidence.md)).

### Model Weight Authentication (Chutes)

See [Model Weights Attestation](model_weights.md) for viable weight-authentication paths (such as IMA-based weight file verification, which aligns with sek8s's existing IMA stack, alongside compose-attested and dm-verity alternatives) and why HuggingFace baselines and `cllmv` per-token binding alone do not close Gap 2.

### Independent Measurement Reproduction (Verifiers and Chutes)

To remove reliance on provider-maintained or observer-captured reference measurements (Gap 3), verifiers can independently derive sek8s reference measurements using the reproducible guest build guide ([`docs/reproducing-measurements.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/reproducing-measurements.md)) and offline measurement tooling ([`docs/specs/tdx-measurement-verification.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/specs/tdx-measurement-verification.md#L72-L106)):

1. Build the sek8s guest image from source at the target release commit ([`chutesai/sek8s`](https://github.com/chutesai/sek8s/tree/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd)) using `ansible/guest/inventory-reproduce.yml`.
2. Compute MRTD, RTMR1, RTMR2, and RTMR3 from the built image (`chutes_cvm.measurement.tdx` in [`src/chutes-cvm/chutes_cvm/measurement/tdx.py`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/chutes-cvm/chutes_cvm/measurement/tdx.py#L47-L75)).
3. Compute RTMR0 per hardware topology using `generate_measurements.py` with the topology parameters documented in [`docs/specs/tdx-measurement-verification.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/specs/tdx-measurement-verification.md#L41-L106).
4. Compare the independently derived digests against live deployment quotes.

### Recommended Sequencing

| Priority | Action | Addresses | Effort | Owner |
| --- | --- | --- | --- | --- |
| 1 | Expose IMA manifest and RTMR3 event log | Gaps 1, 2, 4, 6 | Medium | Chutes |
| 2 | Expose container image digests and cosign metadata | Gap 1 | Low | Chutes |
| 3 | Expose model identity metadata and `TeeMeasurementConfig` class | Gaps 2, 5 | Low | Chutes |
| 4 | Forward per-instance `e2e_pubkey` on relayed Chutes evidence | Relay nonce and key binding | Low | Relays |
| 5 | Independent measurement reproduction from [`chutesai/sek8s`](https://github.com/chutesai/sek8s/tree/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd) source | Gap 3 | High | Chutes / Verifiers |

---

## References

- **Chutes documentation:** [Chutes Security/Integrity documentation](https://chutes.ai/docs/core-concepts/security-architecture)
- **Related gap documents:**
  - [Model Weights Attestation](model_weights.md)
  - [NanoGPT Chutes Evidence: No Nonce Binding, No Serving Instance](nanogpt_chutes_evidence.md)
- **Source code (pinned upstream commits):**
  - TDX measurement verification and RTMR0 determinism: [`chutesai/sek8s/docs/specs/tdx-measurement-verification.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/specs/tdx-measurement-verification.md)
  - Reproducing guest image measurements: [`chutesai/sek8s/docs/reproducing-measurements.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/docs/reproducing-measurements.md)
  - Sek8s host setup guide: [`chutesai/sek8s/host-tools/README.md`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/host-tools/README.md)
  - Cosign admission controller: [`chutesai/sek8s/src/sek8s/sek8s/validators/cosign.py`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/sek8s/sek8s/validators/cosign.py#L88) (`CosignClient`: [`src/sek8s/sek8s/clients/cosign.py`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/sek8s/sek8s/clients/cosign.py#L76))
  - TDX offline measurement tooling: [`chutesai/sek8s/src/chutes-cvm/chutes_cvm/measurement/tdx.py`](https://github.com/chutesai/sek8s/blob/3a74f23934c6356444a466c0ec02b4c8ad2bc3dd/src/chutes-cvm/chutes_cvm/measurement/tdx.py#L47-L75)
  - [Measurement Allowlists](../measurement_allowlists.md): canonical MRSEAM and sek8s MRTD/RTMR0–2 allowlist values

---

## Teep Status

| Gap | Current Teep Behavior | Limitation / Next Step |
| --- | --- | --- |
| Gap 1: Container image identity | Reports `N/A` for `build_transparency_log`, `component_recognition`, `provider_signer_recognition`, `component_signature_recognition`, `compose_binding`, and `sigstore_verification` | Blocked on Chutes exposing container image digests and cosign metadata |
| Gap 2: Model weight identity | Returns `Fail` for `measured_model_weights` (`"no model weight hashes"`), allowed to fail in `ChutesDefaultAllowFail` | Update when Chutes exposes model identity or IMA weight hashes |
| Gap 3: LUKS boot enforcement & reference pins | Enforces `tee_measurement` (MRTD + `Sek8sMRSEAMAllow`); pins RTMR0–2 but allows `tee_hardware_config` and `tee_boot_config` to fail in `ChutesDefaultAllowFail` | Pins are observer-captured (not independently reproduced from `chutesai/sek8s`); RTMR2 drift observed on fleet |
| Gap 4: Runtime attestation (RTMR3) | Reports `N/A` for `event_log_integrity` (`"Chutes RTMR verification is validator-side; event log not exposed"`) | Implement RTMR3 replay when Chutes exposes the event log |
| Gap 5: GPU-to-measurement binding | Enforces `nvidia_nonce_client_bound` (`chutes.GPURequesterNonce`); allows `nvidia_signature` and `nvidia_nras_verified` to fail in `ChutesDefaultAllowFail` | Cannot verify `TeeMeasurementConfig` `expected_gpus` / `gpu_count` until exposed |
| Gap 6: IMA manifest | No IMA verification implemented (not exposed by API) | Implement IMA-to-RTMR3 cross-check once Chutes exposes IMA manifests |
| Evidence wrapper & nonce echo | Allows `nonce_match` to fail in `ChutesDefaultAllowFail` (`"no echoed nonce; freshness rests on tee_reportdata_binding"`); enforces `tee_reportdata_binding` and `nvidia_nonce_client_bound` | teep does not yet verify `attested_body` `signature` against the entry's quote-bound certificate public key (`REPORTDATA[32:64]`); blocks NanoGPT Chutes relay because `e2e_pubkey` is absent (see [NanoGPT Chutes Evidence](nanogpt_chutes_evidence.md)) |

- **Pins, Go symbols, factor defaults, and envelope handling:** Complete measurement pins (`Sek8sMRSEAMAllow`, `Sek8sMRTDAllow`, `RTMR0`–`RTMR2`), TOML override behavior, `ChutesDefaultAllowFail`, `InapplicableFactors` detail strings, and `attested_body` handling across direct Chutes, Phala Cloud, and NanoGPT paths are maintained in [Chutes provider support](../providers/chutes/chutes_support.md#measurement-pins-factor-enforcement-and-applicability) and [Measurement Allowlists](../measurement_allowlists.md#sek8s-chutes--mrtd-and-rtmr0-2).
- **Committed capture baseline (`internal/integration/testdata/current/chutes_chutes`, 2026-11-13, `Qwen/Qwen3.6-27B-TEE`):** Reports MRTD `261ce538b435e2d0…` (shared by sek8s `1.3.1`, `1.4.0`, and `1.4.1`) and passing `RTMR0`, while `tee_boot_config` fails on unpinned `RTMR2` `e1de99043052f3e1…` (allowed to fail in `ChutesDefaultAllowFail`, so teep reports it without blocking).
