# Hardware Attestation Binding Issues and Mitigations

Two independent hardware attestation gaps affect the current Intel TDX and NVIDIA Hopper Confidential Computing stack: physical extraction of CPU attestation signing keys lets an attacker with physical access to any compatible hardware forge remote attestation quotes, and missing cryptographic binding between CPU and GPU attestation lets an attacker with no physical access combine fresh evidence from separate machines. No compensating controls exist in the current hardware or protocol stack, so closing both gaps requires a layered remediation path from registry checks and software binding to platform-level dual attestation and next-generation hardware.

## The Problem

Current confidential AI deployments pair an Intel TDX Confidential Virtual Machine (CVM) with an NVIDIA Hopper confidential GPU, but the two hardware attestation chains have two independent structural gaps. Although the gaps are separate, they compound directly and their remediations overlap across the same trust layers.

First, physical memory interposition on any compatible host can extract a CPU's attestation signing keys, allowing an attacker with physical access to forge vendor-trusted quotes carrying arbitrary software claims and keys. Second, without requiring physical access, an attacker can exploit the fact that CPU and GPU attestation reports share only a client nonce and never reference each other by combining fresh evidence from two separate physical machines.

When a client runs every check available today, the user keeps proof that a genuine NVIDIA GPU signed fresh hardware measurements for the client's nonce and that a valid vendor-signed CPU quote was presented. The user does not keep assurance against a physical attacker who extracts CPU signing keys, and does not keep assurance that the attested CPU and GPU reside in the same physical machine.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Exposure | Fix |
| --- | --- | --- |
| [Gap 1: CPU attestation key extraction](#gap-1-cpu-attestation-key-extraction) | Physical key extraction enables forged quotes with attacker keys | [Hardware allowlists](#layer-1-registry-based-cpu-identity-proof-of-cloud) (partial); [platform dual attestation](#layer-3-platform-level-dual-attestation-tpm--tee) (full) |
| [Gap 2: Unbound CPU and GPU attestation](#gap-2-unbound-cpu-and-gpu-attestation) | Combined CPU and GPU evidence from separate physical machines | [CPU-quote GPU hash](#layer-2-application-layer-gpu-binding-in-tdx-reportdata), [TPM/vTPM measurement](#layer-3-platform-level-dual-attestation-tpm--tee), and [hardware PCIe binding](#layer-4-hardware--silicon-binding-tdx-connect--tdisp) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Gap 1: CPU Attestation Key Extraction

- **Exposure:** Complete loss of remote attestation integrity and inference confidentiality. The attacker can impersonate any CVM configuration, bind attacker-controlled encryption and signing keys to a forged quote, and decrypt all end-to-end encrypted traffic.
- **Attacker:** Anyone with brief physical access to any compatible Intel TDX host — not necessarily the provider's own machine.
- **Attack:** Use a portable memory bus interposer to recover the CPU's attestation signing keys, then forge hardware quotes carrying arbitrary software measurements, firmware claims, and attacker-chosen workload keys.
- **Current controls:** None.
- **Control gap:** A forged quote signed with extracted keys is cryptographically indistinguishable from a legitimate quote and passes Intel's vendor verification at the highest trust level. Current-generation processors have no hardware fix, and standard attestation protocols bind the quote only to the CPU's extractable key rather than a second platform root of trust.

### Gap 2: Unbound CPU and GPU Attestation

- **Exposure:** False assurance that inference runs on an authenticated confidential GPU. A client cannot confirm that the verified GPU is attached to the verified CPU or processes the workload at all.
- **Attacker:** Any operator or adversary who controls two legitimate machines (or one controlled CPU host plus network access to a legitimate GPU host's attestation endpoint).
- **Attack:** Request fresh GPU attestation from Machine A using the client's nonce, generate a fresh CPU quote on Machine B using the same nonce, and return both evidence blobs together as a single attestation response.
- **Current controls:** None.
- **Control gap:** CPU and GPU attestation chains share only a client-provided nonce. The nonce prevents replaying old evidence, but neither report cryptographically references or commits to the other, so a remote verifier cannot prove both originated from the same physical machine. Gap 2 is independently exploitable without Gap 1.

**Compound security impact:** Combining Gap 1 and Gap 2 defeats application-layer CPU-to-GPU binding as well. An attacker who extracts CPU signing keys from any compatible machine can forge a CPU quote with fabricated GPU hashes and attacker-controlled workload keys, pair it with fresh genuine GPU evidence relayed from any running confidential GPU, pass all verification checks, establish end-to-end encryption with the attacker's key, and decrypt all inference traffic.

### Operational Impact

- Security-conscious consumers cannot verify from standard attestation responses alone that a workload runs on an uncompromised CPU paired with a local confidential GPU, forcing reliance on out-of-band facility audits or third-party hardware registries.
- Closing both gaps requires coordinated changes across multiple layers — cloud platform virtual TPM provisioning, CVM attestation agents, and eventually next-generation CPU and GPU hardware — rather than a single software update.
- Even where providers add application-layer CPU-to-GPU binding on current Hopper hardware, security teams must manage the residual physical key-extraction risk until platform-level dual attestation is deployed.

---

## Technical Background

### Baseline CPU + GPU Attestation Architecture

In a current Intel TDX + NVIDIA Hopper Confidential Computing deployment, the CPU and GPU produce two separate attestation evidence chains with distinct key-storage boundaries:

```text
┌──────────────────────────────────────────────────────────────────────┐
│                       Physical Host (Current Stack)                  │
│                                                                      │
│  ┌────────────────────────────────────┐   ┌───────────────────────┐  │
│  │        CPU TEE (Intel TDX)         │   │  GPU TEE (Hopper)     │  │
│  │                                    │   │                       │  │
│  │  Measurements: MRTD, RTMR[0..3]    │   │  SPDM measurements    │  │
│  │  REPORTDATA (64 bytes):            │   │  IK: on-die fuses     │  │
│  │    workload keys + client nonce N  │   │  AK: on-package HBM   │  │
│  │                                    │   │  (immune to host DDR5 │  │
│  │  Signed by Intel PCE / QE key      │   │   bus interposition)  │  │
│  │  (transits host DDR5 DRAM)         │   │                       │  │
│  └─────────────────┬──────────────────┘   └───────────┬───────────┘  │
│                    │                                  │              │
│                    │       NO CRYPTOGRAPHIC LINK      │              │
│                    │     (only shared client nonce)   │              │
└────────────────────┼──────────────────────────────────┼──────────────┘
                     ▼                                  ▼
             TDX Quote (DCAP)                 NVIDIA EAT / SPDM Evidence
                     │                                  │
                     └──────────────┬───────────────────┘
                                    ▼
                             Remote Verifier
```

- **Intel TDX CPU attestation:** The TDX Trust Domain (TD) records firmware and software measurements in `MRTD` and runtime measurement registers (`RTMR[0..3]`) and includes a 64-byte `REPORTDATA` field carrying workload key bindings (such as a signing address or TLS fingerprint) and the client nonce. Intel's Provisioning Certification Enclave (PCE) and Quoting Enclave (QE) certify and sign the TDX quote, which remote verifiers validate via Intel DCAP. Because the PCE/QE execution path uses host DDR5 DRAM, its attestation signing keys are exposed to physical DDR5 bus interposition.
- **NVIDIA Hopper GPU attestation:** The GPU holds a device-unique Identity Key (IK) burned into on-die fuses (the private key is destroyed during manufacturing) and regenerates an Attestation Key (AK) deterministically at each chip reset in GPU-local HBM memory, signed by the IK. During attestation, the GPU signs SPDM measurements and the client nonce into an Entity Attestation Token (EAT). Neither the on-die fuses nor on-package HBM is accessible via host DDR5 memory bus interposition, making GPU attestation keys immune to DDR5 bus extraction.
- **Missing link:** On Hopper-generation systems, CPU-to-GPU communication uses encrypted bounce buffers managed in software rather than hardware-enforced PCIe device security. Neither the TDX quote nor the NVIDIA EAT commits to the other by default.

Closing these gaps requires two distinct assurance properties: **platform identity binding** resistant to CPU signing-key extraction (Gap 1), and **cryptographic CPU-to-GPU binding** proving both evidence chains come from the same physical machine (Gap 2). Protocol-specific details for each remediation layer appear in [Remediation](#remediation).

---

## Detailed Gap Analysis

### Gap 1: TDX Attestation Key Extraction (TEE.fail)

[TEE.fail](https://tee.fail/) (Georgia Tech / Purdue / Synkhronix, 2025) demonstrates practical DDR5 memory bus interposition that recovers ECDSA attestation signing keys from Intel's PCE for under $1,000 in portable equipment. This breaks SGX and TDX attestation on fully patched systems.

With recovered signing keys, an attacker can forge TDX quotes containing:

- **Arbitrary measurements (`MRTD`, `RTMR`s)** — fabricating which firmware, kernel, and application code are running.
- **Arbitrary firmware claims** — impersonating any TCB level or CVM configuration.
- **Arbitrary `REPORTDATA`** — binding attacker-controlled encryption or signing keys.

A forged quote is cryptographically indistinguishable from a legitimate one and passes Intel's DCAP verification at the highest trust level. Intel has [acknowledged the vulnerability](https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html), but no hardware fix is available for current-generation processors.

### Gap 2: Unbound CPU and GPU Attestation

CPU attestation (TDX quote) and GPU attestation (NVIDIA EAT / SPDM evidence) are two independent evidence chains sharing only a client-provided nonce. The TDX quote proves "this CVM has these measurements." The GPU EAT proves "this GPU has these measurements and signed with this nonce." Neither evidence chain references or commits to the other.

A remote verifier receiving both evidence blobs cannot prove they originated from the same physical machine. The nonce prevents replay (old evidence cannot be reused with a new nonce), but it does not prevent combining evidence across machines: an attacker controlling two legitimate machines collects fresh GPU evidence from Machine A (with the client's nonce) and a fresh TDX quote from Machine B (with the same nonce), then presents them together.

Although NVIDIA GPU attestation keys are immune to TEE.fail (IK in on-die fuses, AK in on-package HBM), that immunity does not establish CPU-to-GPU binding: authentic GPU evidence from any real GPU can be freely combined with a TDX quote from any other machine.

### Compound Exploitation

When an attacker combines both gaps:

1. Extract TDX attestation signing keys from any Intel TDX machine (Gap 1).
2. Forge a TDX quote with attacker-controlled `REPORTDATA` (binding the attacker's signing key) and legitimate-looking `MRTD`/`RTMR` measurements.
3. Obtain authentic GPU evidence from any real GPU by sending a standard attestation request carrying the client's nonce (Gap 2).
4. Present the forged TDX quote alongside the authentic GPU evidence.

All verification checks pass. The client establishes end-to-end encryption with the attacker's key, and the attacker decrypts all inference traffic. This attack does not require compromising the provider's actual hardware: any Intel TDX machine suffices for key extraction, and GPU evidence can be collected from any running CVM over its normal attestation API.

---

## Remediation

Closing both gaps requires **four additive defense-in-depth layers**, ordered from lowest implementation cost to deepest hardware assurance. No later layer requires removing an earlier one; each layer closes a new attack class or hardens an existing check. Inside Layer 3, two competing protocols (DCEA and CCxTrust/CNCF composite attestation) provide alternative ways to achieve TPM-backed dual attestation.

- **Layer 1 — Registry-based CPU identity ([Proof of Cloud](#layer-1-registry-based-cpu-identity-proof-of-cloud)):** Verifier-side hardware registry check. Conditionally mitigates Gap 1; does not address Gap 2.
- **Layer 2 — Application-layer GPU binding ([GPU Evidence Hash in TDX REPORTDATA](#layer-2-application-layer-gpu-binding-in-tdx-reportdata)):** CVM application and verifier change on existing Hopper hardware. Mitigates standalone Gap 2; does not defend against Gap 1.
- **Layer 3 — Platform-level dual attestation ([TPM + TEE](#layer-3-platform-level-dual-attestation-tpm--tee)):** Binds CVM and GPU attestation to a platform TPM/vTPM via either **DCEA** (Intel TDX) or **CCxTrust / CNCF composite attestation** (vendor-neutral). Fully mitigates Gap 1 and provides platform-level Gap 2 binding.
- **Layer 4 — Hardware / silicon binding ([TDX Connect + TDISP](#layer-4-hardware--silicon-binding-tdx-connect--tdisp)):** Silicon-level PCIe device binding on Granite Rapids CPUs and Blackwell GPUs. Provides hardware-enforced Gap 2 binding; combined with Layer 3, achieves full hardware-level assurance for both gaps.

### Layer 1: Registry-Based CPU Identity (Proof of Cloud)

#### Protocol Overview and Verification

The [Proof of Cloud](https://proofofcloud.org/) alliance maintains a public, append-only, signed registry mapping hardware IDs (Intel DCAP PPIDs, AMD SEV-SNP Chip IDs) to verified physical data center facilities. Alliance members independently verify hardware locations across [three verification levels](https://proofofcloud.org/verification-methods): Level 1 (human-witnessed physical facility visits), Level 2 (automated zk-TLS, vTPM/DCEA, or RFID claims), and Level 3 (continuous monitoring).

To query the registry via its multi-peer quorum protocol, a verifier:

1. Sends the full hex-encoded TDX quote concurrently to a quorum of registry peers (the trust servers extract the PPID on their side).
2. Chains opaque partial signatures sequentially through the peers to obtain a signed JWT confirming registration status.
3. Validates the JWT signature against the registry's signing key and checks the claims (quote hash, timestamp, expiry when present, and machine ID reported by the Stage 1 peers). [Any verifier that skips JWT signature validation accepts the last peer's TLS-authenticated response without verifying the quorum signature](https://github.com/13rac1/teep/issues/267), allowing that peer to return an answer unsigned by the other peers.

#### Binding Strength and Limitations

**Addresses Gap 1 conditionally; does not address Gap 2.** If an attacker extracts TDX signing keys via [TEE.fail](https://tee.fail/) on unauthorized hardware, the forged quote carries a PPID that is absent from the registry or mapped to a different facility, so the verifier rejects it.

**Binding strength: Low-medium (trust-based, conditional on clean enrollment history).** Effectiveness depends on strict assumptions and carries structural limitations:

- **Trust in the alliance:** Consumers must trust that `proofofcloud.org` and alliance members verify facilities honestly and accurately. Multi-party cross-verification reduces but does not eliminate this trust assumption.
- **Pre-enrollment or post-enrollment compromise:** If an attacker extracted TDX signing keys from a machine before enrollment — or compromises an enrolled machine afterward — the attacker holds valid signing keys for an enrolled PPID. Forged quotes carrying that PPID pass the registry check unless continuous monitoring (Level 3) detects the compromise.
- **Registry freshness:** Point-in-time verification allows hardware to be physically moved after verification; Level 3 continuous monitoring mitigates this but is not universally deployed.
- **No GPU coverage:** The registry tracks CPU PPIDs only, not NVIDIA GPU SPDM device certificates.
- **No self-contained proof:** Unlike Layer 3 protocols, the registry acts as an oracle. Even though Level 2 references DCEA and Level 3 performs continuous monitoring, the alliance verifies proofs on behalf of consumers rather than requiring providers to expose live proofs inline to API clients.

**Hardening actions:** Encourage providers to reach Level 2+ automated verification, monitor registry freshness, and require verifiers to validate quorum JWT signatures end-to-end.

### Layer 2: Application-Layer GPU Binding in TDX REPORTDATA

Embed a canonical hash of the GPU attestation evidence inside the TDX `REPORTDATA` field so the TDX quote cryptographically commits to the GPU evidence. A remote verifier can then confirm that the TDX-attested application observed the exact GPU evidence presented.

**Binding strength: Medium (application-layer). Addresses standalone Gap 2 only.** This does not prove hardware co-location at the silicon level, but because the CVM is the trust boundary, committing to the GPU evidence before requesting the TDX quote prevents an external attacker from combining evidence from two separate machines without compromising the CPU TEE.

**Does not address Gap 1 (`TEE.fail`).** An attacker with extracted TDX signing keys can forge a TDX quote with arbitrary `REPORTDATA`, including a fabricated hash binding any GPU evidence. Layer 2 must therefore be paired with a Gap 1 defense (Layer 1 for conditional mitigation, Layer 3 for full defense).

#### Provider and Verifier Requirements

**CVM-side changes (for example, Near AI / dstack):**

1. **Collect GPU EAT evidence first.** Collect the full NVIDIA GPU EAT JSON payload before requesting the TDX quote. (Most attestation flows already follow this order, as the GPU driver collects SPDM measurements before the TDX report is requested.)
2. **Compute a canonical hash over raw bytes.** Hash the GPU EAT JSON byte-for-byte as received from the GPU driver without re-serialization, pretty-printing, or field reordering:
   ```text
   gpu_evidence_hash = SHA256(nvidia_eat_json_bytes)
   ```
3. **Extend TDX `REPORTDATA` derivation.** Extend the 64-byte `REPORTDATA` layout so it commits to the GPU evidence hash. For example, extending Near AI's current layout:
   ```text
   # Current layout
   [0:32]  SHA256(signing_address_bytes || tls_fingerprint_bytes)
   [32:64] raw client nonce (32 bytes)

   # Extended layout
   [0:32]  SHA256(signing_address || tls_fingerprint || gpu_evidence_hash)
   [32:64] raw client nonce
   ```
4. **Return the GPU evidence hash or raw payload.** Include `gpu_evidence_hash` (or the raw GPU EAT bytes from which it is recomputed) in the attestation response so verifiers can reconstruct `REPORTDATA`. No hardware changes are required.

**Verifier-side changes:** Recompute `gpu_evidence_hash` from the raw NVIDIA EAT payload, reconstruct the expected `REPORTDATA` using the provider's derivation formula, and compare it against the TDX quote's `REPORTDATA` field using constant-time comparison.

**Existing format precedent (Tinfoil V3):** Tinfoil's V3 attestation format implements Layer 2 binding by carrying endorsed `crypto_material` (TLS key fingerprint and HPKE key) and `device_evidence` sections and deriving:

```text
crypto_material_hash = SHA-256(crypto_material section bytes)
device_evidence_hash = SHA-256(device_evidence section bytes)
REPORTDATA[0:32]     = SHA-256(algorithm URI || nonce || crypto_material_hash || device_evidence_hash)
REPORTDATA[32:64]    = zeros
```

Because CPU hardware signs `REPORTDATA` inside the TDX or SEV-SNP report, the device evidence hash is hardware-authenticated. Tinfoil also states that its enclaves check the PCIe topology of 8-GPU HGX systems and abort boot when `nvattest` local verification fails. Even when a verifier checks `device_evidence`, this format retains the residual risks of Layer 2: it does not mitigate Gap 1 (`TEE.fail`) and remains vulnerable to the GPU evidence relay attack below.

#### Residual Risk: GPU Evidence Relay Attack

Combining Layer 1 (Proof of Cloud) and Layer 2 (`REPORTDATA` hashing) blocks independent exploitation of Gap 2, but an attacker who previously extracted TDX signing keys from an enrolled machine defeats both layers simultaneously. One might assume that extending Proof of Cloud to map CPU PPIDs to GPU device certificate fingerprints would close this gap because NVIDIA GPU keys are immune to `TEE.fail`. However, a **GPU evidence relay attack** succeeds without continued physical access or CVM compromise:

```text
Precondition: Attacker previously extracted TDX signing keys from
Machine-A (enrolled in Proof of Cloud with PPID-A, GPU-A installed).
Machine-A continues running normally. Attacker has left the facility.

1. Client sends attestation request (nonce=N) to attacker's service.
2. Attacker relays nonce N to Machine-A's attestation API.
   (This is a standard API request — indistinguishable from a
   legitimate client.)
3. Machine-A's CVM collects GPU evidence from GPU-A with nonce N
   and returns {real TDX quote, real GPU EAT evidence}.
4. Attacker DISCARDS Machine-A's real TDX quote.
5. Attacker FORGES a TDX quote using extracted keys:
   - PPID = PPID-A (passes Proof of Cloud)
   - REPORTDATA = binding(ATTACKER_signing_key, gpu_evidence_hash)
   - MRTD / RTMRs = expected legitimate values
6. Attacker returns {forged TDX quote, relayed GPU evidence} to client.

Result: all verification checks pass.
Client establishes E2EE with attacker's signing key.
Attacker decrypts all inference traffic.
```

This attack works because:

- **GPU evidence is bound to the nonce, not to the TDX quote or CVM identity.** The SPDM evidence proves only that GPU-A signed those measurements with nonce `N`.
- **The CVM's attestation API is network-accessible.** Any client can request attestation with an arbitrary nonce, making the relay indistinguishable from legitimate traffic.
- **`REPORTDATA` is entirely fabricated.** `TEE.fail` gives the attacker full control over the forged quote, letting the attacker bind their own signing key alongside the relayed GPU evidence hash.
- **No physical access or CVM compromise is required at attack time.** The attacker needs only previously extracted TDX signing keys and network access to Machine-A's attestation API.

Even if Proof of Cloud tracked GPU device certificate fingerprints alongside CPU PPIDs, the relay attack still succeeds because the attacker relays genuine, fresh GPU evidence from Machine-A's actual registered GPU.

### Layer 3: Platform-Level Dual Attestation (TPM + TEE)

Live cryptographic dual attestation binds CVM attestation to a second hardware trust root — a platform TPM or vTPM whose Attestation Key (AK) is sealed to the platform's measured boot state. Even if an attacker extracts TDX signing keys via `TEE.fail`, they cannot reproduce the TPM quote off-platform because the TPM AK is not extractable over the host DDR5 memory bus. Unlike Layer 1 (Proof of Cloud), live TPM-backed attestation is **not vulnerable to pre-enrollment compromise** and produces self-contained proofs that any remote verifier can check directly at request time when providers expose them in-band in their attestation API responses.

Deploying Layer 3 makes TPM-backed dual attestation the primary defense for both gaps, while Layers 1 and 2 remain valuable defense-in-depth checks that catch implementation bugs or regressions in the TPM measurement chain. Two competing protocol families implement Layer 3: **DCEA** (Intel TDX-specific) and **CCxTrust / CNCF composite attestation** (vendor-neutral).

#### Approach A: DCEA / vTPM Platform-Mediated Binding (Intel TDX)

The [DCEA](https://arxiv.org/html/2510.12469v1) (Data Center Execution Assurance) protocol cross-checks Intel TDX Runtime Measurement Registers (`RTMR`s) against vTPM Platform Configuration Registers (`PCR`s) signed by a sealed AK whose Endorsement Key Certificate (EKC) chains to the cloud provider's root CA. Originally designed for CVM-to-platform binding (Gap 1), DCEA also covers Gap 2 by extending the GPU's SPDM device identity into the vTPM PCR chain:

```text
┌──────────────────────────────────────────────────────────────────┐
│                     Physical Platform (Cloud)                    │
│                                                                  │
│  ┌──────────┐     vTPM PCRs      ┌──────────────────────────┐   │
│  │ Platform │  PCR 0-7: boot     │         CVM (TD)         │   │
│  │ TPM/vTPM │  PCR 8-15: OS      │                          │   │
│  │          │  PCR N: GPU SPDM   │  RTMR[0-2] ↔ PCR map     │   │
│  │  AK sealed   identity hash    │  report_data = H(AK_pub) │   │
│  │  to PCRs │                    │                          │   │
│  └────┬─────┘                    │   ┌──────────────────┐   │   │
│       │                          │   │  NVIDIA GPU      │   │   │
│       │    EKC chain → provider  │   │  SPDM session    │   │   │
│       │                          │   │  EAT evidence    │   │   │
│       │                          │   └──────────────────┘   │   │
│       │                          └──────────────────────────┘   │
└──────────────────────────────────────────────────────────────────┘

Verifier checks:
  1. TD RTMRs ↔ vTPM PCRs match  (CVM bound to platform — Gap 1)
  2. GPU SPDM identity in PCRs   (GPU bound to platform — Gap 2)
  3. NVIDIA EAT matches PCR GPU  (GPU evidence consistent — Gap 2)
  4. AK sealed to PCRs           (no cross-machine replay — Gap 1 + 2)
  5. EKC chains to provider      (platform is in data center — Gap 1)
```

**Binding strength: Medium-high (platform-mediated via measured boot).** Stronger than Layer 2 because the binding is rooted in the platform's measured boot chain and hardware-enforced TPM sealing policy, but weaker than Layer 4 silicon binding because it still depends on the host software stack extending the GPU identity into PCRs accurately.

**TDX RTMR ↔ vTPM PCR mapping:** Per [DCEA](https://arxiv.org/html/2510.12469v1) and Intel TDX documentation, measurements overlap as follows:

| TDX Register | vTPM PCRs | Covered Components |
| --- | --- | --- |
| `MRTD` | PCR 0 | Virtual firmware (immutable image) |
| `RTMR[0]` | PCR 1, 7 | Virtual firmware data and configuration |
| `RTMR[1]` | PCR 2–5 | OS kernel, initrd, boot parameters |
| `RTMR[2]` | PCR 8–15 | OS applications / user-space integrity |
| `RTMR[3]` | — | Reserved (runtime extensions) |

GPU SPDM device identity and measurements extend into PCRs in the `RTMR[2]` range (PCR 8–15, such as PCR 14 or PCR 15), covering OS-level device enumeration and driver initialization.

**Provider-side requirements (for example, Near AI / dstack):**

1. **Expose a vTPM to the CVM.** Provision a vTPM instance for the TD guest (available today on Google Cloud for TDX CVMs; custom stacks such as dstack must expose a vTPM to TD guests).
2. **Extend GPU SPDM identity into vTPM PCRs.** During CVM boot, after the NVIDIA driver establishes the SPDM session, compute `gpu_spdm_hash = SHA256(gpu_device_certificate_bytes)` and extend it into a designated PCR (such as PCR 14 or 15) via `TPM2_PCR_Extend`.
3. **Bind the AK public key into the TD report.** Embed `SHA256(AK_public_key)` in the TDX report's `report_data` field (or `MRCONFIGID`).
4. **Seal the vTPM AK to PCR policy.** Seal the AK private key under a TPM policy covering PCRs 0–7 (boot chain) and the GPU-extended PCR so the AK can sign quotes only in the expected measured state with the expected GPU.
5. **Expose composite evidence in-band.** Return the TDX quote (with AK hash), vTPM quote (PCRs signed by the sealed AK), vTPM EKC chain, and NVIDIA EAT evidence directly in the attestation API response.

**Verifier-side requirements:** Verify the TDX quote via Intel QE; verify the vTPM quote signature and EKC chain to a known cloud provider root CA; confirm `SHA256(AK_public_key)` matches `report_data`; cross-check `RTMR` ↔ `PCR` consistency; and confirm `SHA256(gpu_device_certificate)` from the NVIDIA EAT matches the GPU-extended PCR.

**Security analysis (DCEA attack classes A1–A6 applied to Gaps 1 and 2):**

| Attack | Gap | Mitigation |
| --- | --- | --- |
| **[TEE.fail](https://tee.fail/) key extraction** (attestation forgery) | Gap 1 | Even with extracted TDX keys, the attacker cannot reproduce the TPM quote signed by the platform-sealed AK; EKC chains to the provider's data center |
| **Cross-machine CPU evidence substitution** (quote from wrong machine) | Gap 1 | AK is sealed to PCRs of the specific platform; RTMR ↔ PCR cross-check detects mismatch; EKC chain pinpoints platform identity |
| **Cross-machine GPU evidence substitution** (GPU evidence from different machine) | Gap 2 | GPU SPDM identity is in the PCRs; AK is sealed to those PCRs; a quote from Machine B's vTPM will not contain Machine A's GPU identity |
| **vTPM quote forgery** | Gap 1 + 2 | AK sealed to PCR state; forged quotes fail signature or PCR policy |
| **Relay / proxy** | Gap 1 + 2 | AK hash embedded in TD `report_data`; nonce freshness; concurrent challenges with timing bounds |
| **GPU evidence replay** | Gap 2 | GPU SPDM hash in PCRs binds to platform; replayed GPU evidence mismatches the vTPM quote |

**Deployment considerations:**

- **GPU PCR extension:** Current NVIDIA GPU drivers do not extend SPDM measurements into vTPM PCRs; the CVM attestation agent or driver initialization scripts must perform this extension.
- **Bare-metal variant:** On bare-metal hosts ([DCEA](https://arxiv.org/html/2510.12469v1) Scenario II), a discrete hardware TPM replaces the vTPM, Intel TXT extends measurements into PCR 17–18 for stronger host measurement binding, and the GPU SPDM identity would be extended into a TXT-measured PCR.
- **Privacy:** The vTPM EKC encodes deployment metadata (cloud region, availability zone). Where privacy is required, DCEA proposes running the cross-check inside the TD and releasing a boolean result or zero-knowledge set-membership proof.
- **Direct vs. registry verification:** Proof of Cloud can verify DCEA proofs via its Level 2/3 vTPM method as a fallback, but direct in-band exposure of vTPM quotes and EKC chains to API clients eliminates trust in the registry operator and provides request-time assurance.

**Cloud provider coverage:** Because DCEA relies on Intel TDX `RTMR` ↔ vTPM `PCR` overlap, it is Intel TDX-specific (AMD SEV-SNP does not expose equivalent RTMRs). Per the [DCEA paper](https://arxiv.org/html/2510.12469v1) (Table 4):

| Platform | TDX CVM | vTPM | Bare metal TDX | HW TPM | DCEA feasibility |
| --- | --- | --- | --- | --- | --- |
| **GCP** | ✅ | ✅ | ✅ | ✅ | ✅ Full (reference implementation exists) |
| **Azure** | ✅ | ✅ | ❌ | ❌ | ⚠️ Scenario 1 only; paravisor approach has measurement overlap caveats |
| **AWS** | ❌ | ✅ | ❌ | ❌ | ❌ No Intel TDX support |
| **IBM Cloud** | ✅ | ⚠️ | ❌ | ❌ | ⚠️ Limited vTPM support |
| **OVH** | ✅ | ❌ | ✅ | ⚠️ | ❌ No vTPM for Scenario 1 |

Google Cloud hosts the only existing DCEA reference implementation. On Azure, the paravisor architecture produces PCR measurements that the DCEA authors note do not overlap with guest OS runtime and platform configuration; Intel Trust Authority supports [Azure vTPM + TDX](https://docs.trustauthority.intel.com/main/articles/tutorial-azure-vtpm.html) attestation, making Azure plausible but unvalidated for DCEA. Providers not running on managed vTPM infrastructure must provision vTPM support themselves.

#### Approach B: Composite Attestation via TPM + TEE Collaborative Trust (CCxTrust / CNCF)

The [CCxTrust](https://arxiv.org/html/2412.03842v2) architecture and the [CNCF hybrid attestation proposal](https://www.cncf.io/blog/2025/10/08/a-tpm-based-combined-remote-attestation-method-for-confidential-computing/) provide a vendor-neutral alternative to DCEA that works across Intel TDX, AMD SEV-SNP, and ARM CCA. Instead of relying on TDX-specific `RTMR` ↔ `PCR` overlap, they bundle TEE-native reports and TPM quotes into a single joint signed attestation envelope.

**Architecture:** [CCxTrust](https://arxiv.org/html/2412.03842v2) defines three collaborative roots of trust:

- **Root of Trust for Measurement (RTM):** The TEE measures the CVM (`MRTD`, `RTMR`s or SEV-SNP launch measurements), while the TPM independently measures the platform boot chain and attached devices (`PCR`s).
- **Root of Trust for Report (RTR):** The TEE and TPM collaboratively generate a composite attestation report with cross-referencing nonces and measurement hashes to prevent combining evidence across machines.
- **Root of Trust for Storage (RTS):** The TPM provides sealed storage for keys across reboots and migration.

For GPU binding, the TPM measurement chain records platform boot (PCR 0–7), OS and hypervisor (PCR 17–18 via TXT on bare metal), and GPU driver SPDM device discovery (extended PCR), then bundles the TEE quote, TPM quote, and NVIDIA EAT evidence with cross-referencing hashes.

**Binding strength: Medium (composite evidence with two independent hardware trust roots).** An attacker must compromise both the TEE and TPM roots simultaneously to combine evidence across machines.

**Provider-side requirements:** Deploy a Confidential TPM (CTPM) inside the CVM or at the highest guest privilege level (VMPL 0 on AMD SEV-SNP, VTL / TD partition on Intel TDX), extend GPU SPDM evidence into CTPM PCRs before generating the composite report, bundle the TEE quote + TPM quote + NVIDIA EAT with cross-referencing hashes (such as embedding the TPM quote hash in TEE `report_data`), and optionally register with an Owner Certificate Authority (OCA) acting as both TEE OCA and TPM Privacy CA to decouple trust from CPU and GPU vendors.

**Verifier-side requirements:** Parse the composite report, verify the TEE quote (vendor QE), TPM quote (EKC/AK chain), and GPU EAT (NVIDIA certificate chain) independently, cross-check shared nonces, measurement hashes, and GPU device identity across the TPM PCRs and NVIDIA EAT, and verify the OCA chain when used.

#### Comparing Layer 3 Approaches (DCEA vs. CCxTrust / CNCF)

| Aspect | Approach A: [DCEA](https://arxiv.org/html/2510.12469v1) | Approach B: [CCxTrust](https://arxiv.org/html/2412.03842v2) / [CNCF](https://www.cncf.io/blog/2025/10/08/a-tpm-based-combined-remote-attestation-method-for-confidential-computing/) |
| --- | --- | --- |
| **Primary mechanism** | `RTMR` ↔ `PCR` cross-check | Joint attestation report |
| **TPM role** | Platform identity and measurement root | Independent measurement root + sealed storage |
| **GPU binding** | GPU SPDM hash extended into PCR | GPU SPDM hash in composite report + PCR |
| **Trust model** | Cloud provider issues EKC; proofs verifiable by any client | Owner CA (third-party or self-managed) |
| **Vendor lock-in** | Requires Intel TDX (`RTMR` mapping) | Works across TDX, SEV-SNP, ARM CCA |
| **TEE.fail defense** | Strong (TPM as second root prevents replay of forged TEE quotes) | Strong (same TPM defense) |
| **Client-verifiable** | Yes, if provider exposes proofs in API (Proof of Cloud registry is fallback) | Yes, composite report is self-contained |
| **Maturity** | Reference implementation on GCP | Prototype on AMD SEV-SNP; CNCF spec in progress |

If a deployment targets non-Intel TEEs (such as AMD SEV-SNP) or if DCEA's cloud provider constraints block adoption, Approach B becomes the primary Layer 3 path rather than a parallel track.

### Layer 4: Hardware / Silicon Binding (TDX Connect + TDISP)

Intel TDX Connect and PCI-SIG TDISP (TEE Device Interface Security Protocol) extend the CPU TEE boundary directly to PCIe devices over encrypted links, eliminating software bounce buffers and binding CPU and GPU attestation at the silicon level.

**Binding strength: Strong (hardware-enforced).** The CPU's TDX Connect report incorporates the GPU's SPDM identity directly into the trust domain measurement, while PCIe IDE encrypts and authenticates CPU-to-GPU traffic without host software intermediation. Combined with Layer 3's TPM-backed Gap 1 defense, Layer 4 achieves complete hardware-level assurance for both gaps while retaining Layers 1–3 as defense in depth.

```text
┌─────────────────────────────────────────────────────────────┐
│                        CVM (Trust Domain)                   │
│                                                             │
│  ┌─────────────┐    TDISP/IDE     ┌──────────────────────┐  │
│  │  CPU TEE    │◄════════════════►│  GPU TEE (Blackwell) │  │
│  │  (TDX)      │   encrypted PCIe │  TDISP DSM           │  │
│  │             │   link           │                      │  │
│  │  TSM manages│                  │  SPDM Responder      │  │
│  │  device     │                  │  Device Identity     │  │
│  │  binding    │                  │  fused in silicon    │  │
│  └──────┬──────┘                  └──────────────────────┘  │
│         │                                                   │
│         ▼                                                   │
│  TDX Connect Report                                         │
│  - TD measurements                                          │
│  - Device SPDM identity ◄── hardware-attested binding       │
│  - IDE channel proof                                        │
└─────────────────────────────────────────────────────────────┘
```

#### Protocol Stack and Implementation Requirements

| Layer | Protocol | Function |
| --- | --- | --- |
| Link encryption | **IDE** (Integrity and Data Encryption) | Encrypts all PCIe TLP traffic between CPU and GPU |
| Device interface | **TDISP** (TEE Device Interface Security Protocol) | Manages the device interface lifecycle and establishes trusted device interfaces (TDIs) |
| Device authentication | **SPDM** (Security Protocol and Data Model) | GPU authenticates to CPU using hardware-fused identity key; mutual attestation |
| Key management | **IDE_KM** | Manages encryption keys for the IDE stream |
| CPU-side coordination | **TSM** (TEE Security Manager) | Defines and enforces security policies for device integration |
| GPU-side coordination | **DSM** (Device Security Manager) | Works with TSM to establish secure channels |

- **Hardware requirements:** Intel Xeon 6 ("Granite Rapids") or later CPUs with TDX Connect (Sapphire Rapids and Emerald Rapids do not support TDX Connect); NVIDIA Blackwell GPUs (B200, B300, or later — Hopper H100/H200 GPUs do not support TDISP; per the NVIDIA SecureAI whitepaper, *"To enable TDISP/IDE end-to-end, both the GPU and CPU should support it"*); IDE flow-through PCIe switches if switches sit between CPU and GPU (direct CPU-to-GPU PCIe links need no switch support); and updated GPU VBIOS/driver firmware with TDISP support.
- **Software / OS requirements:** Host Linux kernel with TDX Connect and TDISP guest support (Ubuntu 25.10+ or equivalent); CVM guest kernel with TDISP device driver support; updated NVIDIA kernel-mode and user-mode drivers participating in the TDISP handshake and IDE key exchange; and a CVM attestation agent requesting a TDX Connect report containing the attached GPUs' SPDM identities.
- **Verifier-side requirements:** Parse TDX Connect reports (extended TDX quote format with device identity claims), validate the embedded SPDM device identity against NVIDIA's Device Identity Root CA, and cross-reference that device identity against the NVIDIA EAT evidence.
- **Deployment timeline (as of March 2026):** Granite Rapids CPUs with TDX Connect are available; Blackwell GPUs with TDISP hardware support are shipping while the TDISP software stack matures; Intel and NVIDIA have demonstrated bounce-buffer composite attestation and expect full TDISP production readiness in late 2026 / 2027.

### Cumulative Security Posture and Rollout Sequence

Each stage adds a defense layer without removing prior layers, progressing from verifier-only checks and CVM software updates to platform vTPM provisioning and hardware upgrades.

| Stage | Added / active layer | Action | Owner | Gap 1 (TEE.fail) | Gap 2 (CPU-GPU) | Residual risk |
| --- | --- | --- | --- | --- | --- | --- |
| **Stage 1** | Layer 1 (Proof of Cloud) | Strengthen Proof of Cloud verification and quorum signature checks | Verifier | ⚠️ Conditional | ❌ Open | `TEE.fail` on enrolled machines; all cross-machine GPU evidence substitution |
| **Stage 2** | + Layer 2 (`REPORTDATA` hash) | Hash GPU EAT evidence into TDX `REPORTDATA` | Provider (CVM app) + Verifier | ⚠️ Conditional | ✅ App-layer | `TEE.fail` defeats both simultaneously via [GPU evidence relay](#residual-risk-gpu-evidence-relay-attack) |
| **Stage 3** | + Layer 3 (Approach A: DCEA / vTPM) | Deploy DCEA / vTPM with GPU PCR extension and inline proofs | Provider (infrastructure) + Verifier | ✅ Full (TPM) | ✅ Platform + app | Host measurement chain error (mitigated by measured boot); DCEA cloud coverage is limited |
| *(parallel)* | Layer 3 (Approach B: CCxTrust / CNCF) | Adopt CCxTrust / CNCF composite reports for SEV-SNP / heterogeneous TEEs | Standards + Provider + Verifier | ✅ Full (TPM) | ✅ Composite + app | Standards maturity and host measurement chain error |
| **Stage 4** | + Layer 4 (TDX Connect + TDISP) | Upgrade to Granite Rapids + Blackwell TDX Connect / TDISP | Provider (hardware) + Verifier | ✅ Full (TPM) | ✅ Silicon + platform + app | Silicon bugs; deepest defense in depth across all layers |

---

## References

### Intel TDX Connect

- [Intel TDX Connect Architecture Specification](https://cdrdv2.intel.com/v1/dl/getContent/773614) (Intel, accessed 2026-03)
- [Intel TDX Connect TEE-IO Device Guide (v0.6.5)](https://cdrdv2-public.intel.com/772642/whitepaper-tee-io-device-guide-v0-6-5.pdf) (Intel, v0.6.5)
- [Confidential AI with GPU Acceleration: Bounce Buffers Offer a Solution Today](https://community.intel.com/t5/Blogs/Tech-Innovation/Artificial-Intelligence-AI/Confidential-AI-with-GPU-Acceleration-Bounce-Buffers-Offer-a/post/1740417) (Intel blog, March 2026)

### NVIDIA Confidential Computing

- [Confidential Compute on NVIDIA Hopper H100](https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf) (NVIDIA whitepaper, WP-11459-001_v1.0) — GPU device-unique Identity Key (IK) is burned into fuses; Attestation Key (AK) is regenerated deterministically at each chip reset and signed by IK; private IK keys are destroyed during manufacturing. Keys reside in on-die fuses and GPU-local HBM, not host DDR5 DRAM.
- [NVIDIA Secure AI with Blackwell and Hopper GPUs](https://docs.nvidia.com/nvidia-secure-ai-with-blackwell-and-hopper-gpus-whitepaper.pdf) (NVIDIA whitepaper, WP-12554-001_v1.3)
- [NVIDIA CC Deployment Guide for TDX](https://docs.nvidia.com/cc-deployment-guide-tdx.pdf) (NVIDIA SecureAI, accessed 2026-03)
- [Hopper Single GPU Attestation Example — Quick Start Guide](https://docs.nvidia.com/attestation/quick-start-guide/latest/attestation-examples/hopper_single_gpu.html) (NVIDIA documentation, accessed 2026-03)
- [nvTrust: Ancillary Software for NVIDIA Trusted Computing Solutions](https://github.com/NVIDIA/nvtrust) (NVIDIA)

### Composite Attestation and Cloud Tooling

- [Seamless Attestation of Intel TDX and NVIDIA H100 TEEs with Intel Trust Authority](https://community.intel.com/t5/Blogs/Products-and-Solutions/Security/Seamless-Attestation-of-Intel-TDX-and-NVIDIA-H100-TEEs-with/post/1525587) (Intel blog, December 2024)
- [GPU Remote Attestation with Intel Trust Authority](https://docs.trustauthority.intel.com/main/articles/articles/ita/concept-gpu-attestation.html) (Intel Trust Authority documentation, accessed 2026-03)
- [Azure vTPM + TDX Attestation Tutorial](https://docs.trustauthority.intel.com/main/articles/tutorial-azure-vtpm.html) (Intel Trust Authority documentation, accessed 2026-03)

### Academic and Vulnerability Research

- [tee.fail: Breaking Trusted Execution Environments via DDR5 Memory Bus Interposition](https://tee.fail/) (Georgia Tech / Purdue / Synkhronix, 2025) — Practical DDR5 memory bus interposition recovering ECDSA attestation keys from Intel's PCE for under $1,000, breaking SGX and TDX attestation on fully patched systems.
- [Intel Security Announcement: TEE.fail](https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html) (Intel, October 2025)
- [NVIDIA GPU Confidential Computing Demystified](https://arxiv.org/html/2507.02770v1) (Gu et al., IBM Research + Ohio State, 2025) — Security analysis of GPU-CC architecture, attestation flow, SPDM session, and data protection mechanisms.
- [Securing AI Workloads with Intel TDX, NVIDIA Confidential Computing and Supermicro Servers](https://www.supermicro.com/white_paper/white_paper_Intel_TDX.pdf) (Supermicro whitepaper, accessed 2026-03)
- [Proof of Cloud: Data Center Execution Assurance for Confidential VMs](https://arxiv.org/html/2510.12469v1) (Rezabek et al., Flashbots / TU Munich, 2025) — Defines the DCEA cryptographic protocol binding CVM attestation to platform TPM/vTPM via RTMR-PCR cross-checks; reference implementation on Google Cloud with Intel TDX and Intel TXT.
- [CCxTrust: Confidential Computing Platform Based on TEE and TPM Collaborative Trust](https://arxiv.org/html/2412.03842v2) (Shang et al., Chinese Academy of Sciences, 2024) — Collaborative roots of trust (RTM, RTR, RTS) combining TEE and TPM with a Confidential TPM (CTPM); prototype on AMD SEV-SNP.
- [A TPM-based Combined Remote Attestation Method for Confidential Computing](https://www.cncf.io/blog/2025/10/08/a-tpm-based-combined-remote-attestation-method-for-confidential-computing/) (CNCF / JD.COM, October 2025) — Hybrid attestation combining TEE-native reports with TPM quotes via vTPM in SVSM (VMPL 0 on AMD) or TD partitions (Intel) and Privacy CA vAIK certificates.
- [Remote Attestation of Confidential VMs Using Ephemeral vTPMs](https://dl.acm.org/doi/fullHtml/10.1145/3627106.3627112) (ACM CCS, 2023) — Confidential vTPM emulated inside a TEE and linked to the enclave trust root.
- [The Trust Model of vTPM in Confidential VMs](https://gjolly.fr/blog/ek-cvm-binding/) (Gauthier Jolly, 2025) — Analysis of EK-to-CVM binding and vTPM convergence for confidential VMs.
- [Intel vtpm-td: Trust Domain-based Virtual TPM](https://github.com/intel/vtpm-td) (Intel, 2025) — Dedicated-TD vTPM isolated from the host to mitigate malicious hypervisor proxying.

### Standards

- [PCI-SIG TDISP 1.0 — TEE Device Interface Security Protocol](https://pcisig.com/specifications/tee-device-interface-security-protocol-tdisp) (PCI-SIG, v1.0)
- [DMTF SPDM — Security Protocol and Data Model](https://www.dmtf.org/standards/spdm) (DMTF, accessed 2026-03)
- [PCIe IDE — Integrity and Data Encryption](https://pcisig.com/) (PCI-SIG, PCIe 6.0+)
- [IETF RATS — Remote ATtestation procedureS Architecture (RFC 9334)](https://www.rfc-editor.org/rfc/rfc9334) (IETF, RFC 9334)

### Proof of Cloud Alliance and Industry Context

- [Proof of Cloud — Verifiable Cloud Hardware Registry](https://proofofcloud.org/) (Proof of Cloud Alliance, accessed 2026-03) — Public registry mapping TEE hardware IDs (PPIDs, Chip IDs) to verified physical facilities across three verification levels.
- [Proof of Cloud — Verification Methods](https://proofofcloud.org/verification-methods) (Proof of Cloud Alliance, accessed 2026-03) — Detailed methodologies for Levels 1–3.
- [Secure, Privacy & Verifiable LLMs with GPU TEEs](https://phala.com/posts/GPU-TEEs-is-Alive-on-OpenRouter) (Phala Network blog, April 2025) — Overview of NearAI, RedPill, and Phala GPU TEE inference deployments.

---

## Teep Status

The captured Venice replay fixtures for [dstack GLM Flash](../../internal/integration/testdata/venice_december/dstack/report.txt)
and [ACI compatibility GLM 5.3](../../internal/integration/testdata/current/venice_aci/report.txt)
both allow the failed `cpu_gpu_chain` check. A valid NVIDIA signature and client nonce do not locate the GPU on the quoted machine.

| Gap / Layer | Affected Factor(s) | Current Teep Behavior | Limitation / Next Step |
| --- | --- | --- | --- |
| **Gap 1 / Layer 1 (Proof of Cloud)** | `cpu_id_registry`, `gateway_cpu_id_registry` | Queries Proof of Cloud via a 3-peer quorum protocol and validates JWT claims (`quote hash`, `timestamp`, `expiry`, `machine ID`) | **Unverified JWT signature ([#267](https://github.com/13rac1/teep/issues/267)):** teep does not verify the JWT signature, so the last peer in the chain can return a registered answer unsigned by the other peers and teep reports `Pass`. Enforce JWT signature verification, and enforce `cpu_id_registry` once providers achieve registry coverage |
| **Gap 2 / Layer 2 (`REPORTDATA` GPU hash)** | `cpu_gpu_chain` | Returns `Pass` in [`supply_chain_policy.go` `evalCPUGPUChain`](../../internal/attestation/supply_chain_policy.go) only when `in.TinfoilSC != nil && in.TinfoilSC.GPUHashBound` (otherwise `Fail`); teep sets `GPUHashBound` only from `"gpu_bound=true"` in [`internal/attestpipeline/tinfoil.go`](../../internal/attestpipeline/tinfoil.go), and the only producer (`internal/provider/tinfoil/verify.go:74`) always writes `"gpu_bound=false"`. Allowed in the default `allow_fail` list of every provider except disabled `tinfoil_v3_direct` | Tinfoil V3 binds `device_evidence` into `REPORTDATA`, but teep does not read device evidence yet ([#268](https://github.com/13rac1/teep/issues/268)); rejecting non-empty `device_evidence` blocks the provider, and empty `device_evidence` reports `gpu_bound=false`. Implement GPU hash and `device_evidence` verification, then move `cpu_gpu_chain` from `allow_fail` to enforced once providers adopt it |
| **Gaps 1 + 2 / Layer 3 (DCEA / CCxTrust)** | `cpu_id_registry`, `cpu_gpu_chain` | Not yet implemented | None of teep's current TDX providers runs on managed cloud vTPM infrastructure; teep attests only Tinfoil's SEV-SNP router, to which Intel TDX-specific DCEA does not apply. Add inline DCEA proof verification for TDX providers and track CCxTrust/CNCF composite reports for non-Intel providers |
| **Gap 2 / Layer 4 (TDX Connect + TDISP)** | `cpu_gpu_chain` | Not yet implemented | Requires Granite Rapids CPUs and Blackwell GPUs; add TDX Connect report parsing and NVIDIA SPDM device identity cross-checking as providers upgrade hardware |

### Proof of Cloud Implementation Details and Committed Capture Status

- **Quorum protocol:**
  - **Stage 1:** Teep sends the full hex-encoded TDX quote concurrently to 3 registry peers, which extract the PPID.
  - **Stage 2:** Teep chains opaque partial signatures sequentially through the peers to obtain a signed JWT, then validates the quote hash, timestamp, expiry (when present), and Stage 1 machine ID without verifying the JWT signature ([#267](https://github.com/13rac1/teep/issues/267)). A single unreachable peer fails the 3-of-3 quorum and reports `Skip` (see [#155](https://github.com/13rac1/teep/issues/155)).
- **Factor evaluation rules:**
  - **`cpu_id_registry`:** Reports `Pass` when the quorum returns a JWT; `Fail` when a peer answers HTTP 403 (not registered) or when the evidence has no PPID and no device ID; and `Skip` when the query fails, when teep is offline and has a PPID, or when the evidence has a device ID but no registry.
  - **`gateway_cpu_id_registry`:** Follows the same rules, except it reports `Skip` when the evidence has no PPID and no device ID, and is not applicable to a SEV-SNP gateway.
- **Tinfoil V3 and `cpu_gpu_chain` (committed capture [`tinfoil_v3_cloud_tinfoil`](../../internal/integration/testdata/current/tinfoil_v3_cloud_tinfoil), 2026-11-13):**
  - Teep attests only the Tinfoil router: in the committed `tinfoil_v3_cloud_tinfoil` capture, the router serves an empty `device_evidence` item list and `cpu_gpu_chain` fails, allowed by default.
  - Teep does not verify Tinfoil's claimed 8-GPU HGX PCIe topology or `nvattest` boot check.
  - Tinfoil does not currently implement Proof of Cloud (Layer 1) or TDX Connect (Layer 4).
