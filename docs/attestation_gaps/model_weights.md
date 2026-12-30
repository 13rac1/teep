# Model Weight Authentication: Runtime Weights Not Covered by TEE Measurements

TEE attestation proves that an inference provider boots the expected software stack, but does not prove which model weights the inference engine loads at runtime. A provider can pass every hardware attestation check while serving responses from a cheaper, quantized, or backdoored model, and no hosted TEE inference endpoint exposes a client-verifiable proof of loaded weights today.

## The Problem

A TEE attestation proves that the *software stack* — firmware, operating system kernel, and inference server code — matches an expected build inside a genuine hardware enclave. It does not prove which *data* (model weights) the inference engine loads after startup. Separating multi-gigabyte model weights from the inference container image achieves smaller container images and reuse of one engine build across models at the cost of leaving runtime-loaded weights outside the measured boot chain. The remediations in this report preserve that separation while binding model weights to hardware attestation.

This creates a gap in the trust model: a compromised or dishonest operator can boot the authentic software stack, pass every hardware attestation check, and then load a cheaper, quantized, fine-tuned, or backdoored model. Users and downstream applications that rely on a specific model's capabilities, safety alignment, or licensing terms have no independent way to verify which model generates their responses.

This is an industry-wide limitation of the current TEE attestation stack rather than a failure of any single provider. No hosted TEE inference endpoint exposes model weight hashes or verifiable per-token output bindings to external clients today. Other designs keep engine images separate from model storage while still binding weights to hardware attestation — such as integrity-verified read-only model volumes (as used in Tinfoil's architecture) or hardware-measured runtime file hashes — so operators do not need to bundle weights into the base image to close the gap (though verifying read-only model volumes still requires an attestation quote from the enclave that runs the model rather than from a routing proxy).

When a client runs every attestation check available today, the user still keeps hardware-backed proof of the enclave's authenticity, transport encryption bound to that enclave, and verification of the inference server's boot and container software stack. What remains unverified is the identity and integrity of the model weights loaded into memory.

## Impact

The gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

- **Exposure:** Unverified model identity and integrity for every inference response, enabling:
  - *Model substitution:* Clients receive outputs from a lower-quality, quantized, fine-tuned, or entirely different model than advertised, with no signal from hardware attestation.
  - *Safety alignment bypass:* Clients receive outputs from a backdoored or altered model containing hidden input-triggered behaviors, with no cryptographic proof that the deployed weights match the model that passed safety evaluation.
  - *Intellectual property and billing fraud:* Clients pay premium rates for a claimed frontier model while the provider serves a cheaper substitute.
- **Attacker:** A dishonest provider operator, a compromised infrastructure host, or an attacker who controls the model distribution path or runtime environment outside the measured boot chain.
- **Attack:** The attacker boots the authentic, attested inference software stack inside a genuine TEE so that all hardware and software attestation checks pass, then supplies different, quantized, or tampered model weights when the inference engine loads weights at runtime.
- **Current controls:** Hardware attestation verifies the firmware, kernel, and inference server software stack. One provider architecture (Tinfoil) binds read-only integrity-verified model volumes into the enclave's boot measurements, and some TEE deployments enforce signed container images and encrypted root filesystems at boot.
- **Control gap:**
  - No hosted inference endpoint exposes a client-verifiable cryptographic binding between the attested enclave and the model weights loaded at runtime.
  - Measured boot and signed container images cover the inference engine binary and operating system, not weight files downloaded at runtime.
  - Server-side weight probing and per-token verification mechanisms (where they exist) are privileged, closed-source, or explicitly disabled for TEE instances.
  - Where read-only integrity-verified model volumes exist, a routing layer that omits the backend enclave's attestation quote prevents external clients from verifying the weight binding.

### Operational Impact

- **No independent client verification path:** External clients interacting through inference APIs cannot audit model identity and must rely on provider assertions for which model is loaded, contrary to the trust-minimized goal of TEE attestation.
- **Audit and compliance friction:** Organizations that require verifiable proof of which model weights processed regulated or safety-critical requests cannot satisfy that requirement through standard TEE attestation reports alone.

---

## Technical Background

This section covers the foundational knowledge shared across all remediation approaches: what TEE measurements cover, what they omit, and how the gap manifests in each provider architecture.

### TDX measurement registers and model weights

Intel TDX measurement registers cover the boot chain:

| Register | Covers | Relevant to model weights? |
|----------|--------|---------------------------|
| MRTD | Virtual firmware measurement | No — firmware identity only |
| RTMR0 | Virtual hardware config (CPU, RAM, GPU) | No — hardware config only |
| RTMR1 | Linux kernel measurement | No — kernel identity only |
| RTMR2 | Kernel cmdline + initrd + rootfs hash | No — OS image identity only |
| RTMR3 | Runtime event log (compose hash, instance ID) | **Indirectly** — can be extended |
| MRCONFIGID | `0x01 \|\| SHA256(app_compose)` — Docker Compose manifest | **Indirectly** — binds container images, not model files downloaded inside them |

The key gap: MRTD through RTMR2 measure the *software stack*. MRCONFIGID binds the Docker Compose manifest, which specifies *container images* — but inference engines typically download model weights at runtime *inside* the container, after boot measurements complete.

### Provider architecture differences

The gap manifests differently across provider architectures:

- **Dstack providers** (Venice, Nearcloud, Neardirect): The Docker Compose manifest is bound into `MRCONFIGID`, and image digests are independently verifiable via Sigstore/Rekor. However, the compose manifest specifies the *container image*, not the model weights. The inference engine typically downloads weights at runtime inside the container.

- **Sek8s (Chutes)**: The cosign admission controller verifies container images inside the TEE, and the LUKS-encrypted root filesystem prevents boot-time substitution. The inference engine downloads weights inside the already-measured TEE. See [sek8s_integrity.md](sek8s_integrity.md) for the full Chutes-specific analysis.

- **Tinfoil**: Tinfoil closes the model weight gap by design using dm-verity attested model volumes. The dm-verity root hash is pinned in a measured configuration whose SHA-256 is embedded in the kernel command line (measured into RTMR2). See [dm-verity attested model volumes (Tinfoil V3)](#dm-verity-attested-model-volumes-tinfoil-v3) in Remediation.

---

## Detailed Gap Analysis

### Dstack providers: compose binding does not cover model data

For dstack-based providers (Venice, Nearcloud, Neardirect), a remote verifier can check the chain from TDX hardware through `MRCONFIGID` compose binding to Sigstore-logged container images. However, this chain proves only which *container image* is deployed — not which model weights the inference engine loads. The inference engine downloads weights from HuggingFace (or another external source) at runtime, inside the already-measured container. No current dstack provider includes a model-specific weight image or model identity in the Docker Compose manifest.

### Chutes: existing verification mechanisms exclude TEE instances

Chutes implements two server-side weight verification systems — the watchtower and `cllmv`. Neither is available to external clients for independent verification.

#### Watchtower — server-side weight probing

Source: [`chutesai/chutes-api/watchtower.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/watchtower.py)

The watchtower is Chutes' continuous validator-side monitoring system that probes running instances for integrity. It performs multiple verification passes on each chute:

**What the watchtower checks:**

1. **Model weight file hashes** (`check_llm_weights`): For vLLM/SGLang-templated chutes, the watchtower fetches `model.safetensors.index.json` and `config.json` from HuggingFace for the chute's declared model and revision. It SHA256-hashes the full file contents and compares them against the hash of the same file read from the miner via the encrypted `/_slurp` endpoint. It then parses the safetensors index to enumerate individual weight shard files and spot-checks random byte ranges within randomly selected shards, comparing SHA256 hashes against HuggingFace.

2. **Process command verification** (`check_commands`, `check_live_code`): Reads `/proc/1/cmdline` and the chute source file from the miner to verify the running process and code.

3. **Environment dump verification** (`check_chute`): Checks the Kubernetes environment, `LD_PRELOAD` (`chutes-aegis.so`), SGLang process presence and PID stability, and running command-line arguments.

4. **Ping tests** (`check_pings`): Runs encrypted challenge-response liveness probes.

**Why external clients cannot replicate the watchtower:**

| Requirement | Watchtower has | External clients have |
|------------|---------------|----------|
| Filesystem access to miners | Yes, via encrypted `/_slurp` endpoint | No |
| Validator-miner symmetric keys | Yes (AES-256 from hardware attestation handshake) | No |
| Internal miner HTTP protocol | Yes (Bittensor hotkey-authenticated `miner_client`) | No |
| Redis caching infrastructure | Yes (server-side, caches HF hashes) | No |
| Direct HuggingFace model access | Yes | Yes, but no miner-side comparison target |

**Critical: TEE instances are excluded from watchtower.** The watchtower's [`load_chute_instances()`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/watchtower.py#L80-L97) explicitly filters out TEE instances (line 92):

```python
LaunchConfig.env_type != "tee",  # Exclude TEE
```

For the exact class of instances that run in hardware TEEs, the watchtower's weight verification does not run. TEE instances rely entirely on the measured boot chain (LUKS boot enforcement + cosign admission) rather than runtime filesystem probing for weight integrity.

The watchtower exclusion is architecturally coherent: the TEE's measured boot chain should make filesystem probing redundant because the cosign admission controller prevents loading unsigned images, and the LUKS-encrypted root filesystem prevents boot-time substitution. However, this leaves no runtime verification that the expected model weights are loaded in GPU VRAM after the initial boot sequence.

#### cllmv — per-token LLM verification

Source: [`chutesai/cllmv`](https://github.com/chutesai/cllmv/blob/e7c14d3e67028f2e89f65f6b68989a87668c6be7/src/cllmv/base.py) (Python wrapper), `chutes-aegis.so` / `chutes-aegis-verify.so` (closed-source native libraries)

`cllmv` is a per-token output verification system that cryptographically binds each generated token to the model name and exact HuggingFace revision hash. It detects model substitution attacks where a miner loads a cheaper or different model than claimed.

**How cllmv works:**

The inference engine (SGLang or vLLM, via Chutes' fork) includes `cllmv` hooks that generate a verification token for each output token. The server includes the token in the streaming response as a `chutes_verification` field in each SSE chunk's JSON payload.

The system has two protocol versions:

**V1 (legacy, pre-0.5.5):** An MD5-based interleaving hash.
- Inputs: chunk ID, created timestamp, token text, salt (derived from `config_id`), model name, revision hash
- Output: 32-hex verification token

**V2 (current, >= 0.5.5):** HMAC-SHA256 with an ephemeral session key.
- Session initialization: The miner's `chutes-aegis.so` generates a 312-hex init blob containing an X25519 ephemeral public key. The validator calls `decrypt_session_key()` with its own X25519 private key to derive a shared HMAC session key.
- Inputs: chunk ID, created timestamp, token text, expected token, session key (hex), `sub` (derived from `config_id + rint_nonce + package_hash`), model name, revision hash
- Output: 32-hex HMAC-SHA256 verification token

**Validator-side enforcement** (from [`api/chute/util.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L953-L1053)): The validator checks `cllmv` tokens for the first 3 chunks of each streaming response plus 1% of subsequent chunks (and checks non-streaming responses at [`#L1276-L1315`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L1276-L1315)). A failure raises `InvalidCLLMV` and terminates the miner instance ([`#L1885-L1887`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L1885-L1887)) — **only for non-TEE chutes**.

**cllmv is not enforced for TEE instances.** The validator code explicitly exempts TEE chutes ([`api/chute/util.py#L1037-L1053`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L1037-L1053), [`#L1308-L1315`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L1308-L1315)):

```python
if not cllmv_ok:
    if not chute.tee:
        raise InvalidCLLMV(...)
```

For TEE instances, the validator logs `cllmv` failures without enforcing them. TEE chutes rely on hardware attestation and the measured boot chain rather than per-token software verification.

**Why external clients cannot implement cllmv verification:**

1. **Closed-source algorithm**: The hash generation and validation logic lives in `chutes-aegis.so` and `chutes-aegis-verify.so` — proprietary native libraries. The `chutesai/cllmv` Python package is a `ctypes` wrapper; the actual cryptographic algorithm is not published.

2. **Session key unavailable**: V2 `cllmv` requires an HMAC session key derived from an X25519 key exchange between the miner and the Chutes validator during instance activation. External clients do not participate in this handshake.

3. **Salt/sub depends on internal state**: The `sub` parameter depends on `config_id`, `rint_nonce`, and `package_hashes` — internal Chutes validator state not exposed to clients.

4. **TEE exemption makes it moot**: Because Chutes does not enforce `cllmv` for TEE instances, client-side `cllmv` checking for TEE instances would check a property the provider intentionally does not guarantee.

### Tinfoil: gap closed by design, verifiable only with a backend enclave quote

Tinfoil closes the model weight gap using dm-verity attested model volumes (see [dm-verity attested model volumes (Tinfoil V3)](#dm-verity-attested-model-volumes-tinfoil-v3) in Remediation). The verification chain is Sigstore → code measurements → RTMR2 → kernel cmdline → config hash → dm-verity root hash. A client can follow this chain only with an attestation quote from the enclave that runs the model; Tinfoil's cloud router does not carry that backend enclave quote.

### Summary of per-provider model weight evidence

| Provider | Weight auth mechanism | Available to external clients? |
|----------|----------------------|-------------------------------|
| Venice (dstack and ACI/1) | None | N/A |
| Nearcloud (dstack) | None | N/A |
| Neardirect (dstack) | None | N/A |
| Chutes (sek8s) — watchtower | SHA256 weight file probing, random byte range spot-checks | No (server-side only, TEE-excluded) |
| Chutes (sek8s) — cllmv | Per-token HMAC binding model+revision | No (closed-source, TEE-exempt) |
| Phala Cloud | None | N/A |
| NanoGPT | None | N/A |
| Tinfoil (cloud router) | dm-verity root hash in attested config → Sigstore bundle | No: the router carries no quote of the enclave that runs the model |
| Tinfoil (direct backend enclave) | dm-verity root hash in attested config → Sigstore bundle | No: direct backend enclave hosts did not answer external attestation requests as of 2026-11-12 |

---

## Remediation

Three architectural paths can authenticate model weights with current or near-term TEE infrastructure: [compose-attested model image identity](#compose-attested-model-image-identity-dstack-attestation-chain), [dm-verity attested model volumes](#dm-verity-attested-model-volumes-tinfoil-v3), and [IMA manifest verification](#ima-manifest-verification-requires-provider-api-enrichment). Each path targets a different layer of the stack and fits different deployment models. Three other commonly proposed mechanisms — HuggingFace baselines, per-token output binding, and reproducible inference — are evaluated separately in [Evaluated Approaches That Do Not Close the Gap](#evaluated-approaches-that-do-not-close-the-gap).

### Compose-attested model image identity (dstack attestation chain)

For dstack-based providers (Venice, Nearcloud, Neardirect), the existing dstack attestation chain can authenticate model weights without kernel or API changes: the Docker Compose manifest is cryptographically bound to the TDX hardware attestation, and the images referenced in that manifest can be independently verified through Sigstore and Rekor. If the inference container image and model weight image are built reproducibly from auditable source, the attestation chain proves that a specific model image — and therefore specific model weights — is deployed.

#### The dstack attestation chain for model identity

The full chain from hardware attestation to model identity works as follows:

```
Intel TDX Hardware
  │
  ├── MRSEAM ← Intel TDX module identity (published by Intel)
  ├── MRTD ← Virtual firmware measurement (deterministic per dstack image version,
  │           derivable via reproducible build from Dstack-TEE/meta-dstack)
  ├── RTMR0 ← Virtual hardware config (CPU, RAM, GPU)
  ├── RTMR1 ← Linux kernel measurement
  ├── RTMR2 ← Kernel cmdline + initrd + rootfs hash
  │
  ├── RTMR3 → Event log (replayable)
  │
  └── MRCONFIGID = 0x01 || SHA256(app_compose)
          │
          └── app_compose contains Docker Compose manifest
                │
                ├── image: registry/inference-engine@sha256:<digest>
                │     │
                │     └── Sigstore/Rekor verification:
                │           ├── Rekor transparency log entry exists
                │           ├── DSSE signature verifies against Fulcio cert
                │           ├── SET verifies against Rekor public key
                │           ├── Merkle inclusion proof verifies
                │           └── Fulcio OIDC provenance (source repo, commit, builder)
                │
                └── image: registry/model-weights@sha256:<digest>
                      │
                      └── Same Sigstore/Rekor chain as above
```

A remote verifier checks four links in this chain:

1. **TDX quote verification**: Verify the quote signature against Intel PCS collateral to confirm generation by genuine TDX hardware.
2. **Base image authentication**: Derive `MRTD`, `RTMR1`, and `RTMR2` from the [reproducible build](https://github.com/Dstack-TEE/meta-dstack) using the [`dstack-mr` tool](https://github.com/Dstack-TEE/dstack/tree/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr) to verify that the virtual firmware, kernel, and rootfs match the expected open-source dstack OS image. See the [dstack TDX attestation guide](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/docs/attestation-tdx.md) for the measurement derivation process.
3. **Compose binding**: Compare `MRCONFIGID` in constant time against `0x01 || SHA256(app_compose)` to verify that the Docker Compose manifest running in the CVM matches the manifest declared in the attestation evidence.
4. **Image digest verification**: Extract image digests (`@sha256:...`) from the compose manifest and look them up in the [Rekor transparency log](https://docs.sigstore.dev/logging/overview/). Verify each entry's DSSE signature against the Fulcio certificate, Signed Entry Timestamp (SET) against the Rekor public key, and Merkle inclusion proof against the append-only log, and extract [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/) OIDC provenance metadata (source repository, commit SHA, CI/CD builder identity).

#### How this chain can prove model identity

The Docker Compose manifest can reference **both** an inference engine image **and** a model weights image (or a combined image containing both):

```yaml
services:
  inference:
    image: registry/provider-inference@sha256:abc123...
    volumes:
      - model-data:/models
  model-loader:
    image: registry/model-weights-llama3.1-70b@sha256:def456...
    volumes:
      - model-data:/models
```

Or as a single combined image:

```yaml
services:
  inference:
    image: registry/inference-with-llama3.1-70b@sha256:abc123...
```

In both layouts, the model weights image digest is bound into the compose manifest, which is bound into `MRCONFIGID`, which is bound into the TDX quote.

#### Sigstore verification of model weight images

For the chain to provide cryptographic assurance, the model weights image must carry verifiable Sigstore provenance:

1. **Reproducible image build**: A public Dockerfile downloads specific model weight files by revision hash (for example, from HuggingFace), packages them into a container image, and pushes the image to a registry with a content-addressable digest.
2. **Keyless Sigstore/Cosign signing**: A CI/CD system such as GitHub Actions signs the image using [keyless signing](https://docs.sigstore.dev/cosign/signing/signing_with_containers/) (Fulcio OIDC identity) and records the signature and attestation in the [Rekor transparency log](https://docs.sigstore.dev/logging/overview/).
3. **SLSA provenance and SBOM attestations**: BuildKit or a dedicated attestation tool generates signed provenance documenting the source repository, commit, build parameters, and base image, and logs those attestations in Rekor.
4. **Client provenance audit**: A remote verifier validates the Sigstore chain for the model weights image digest extracted from the compose manifest. When Fulcio OIDC provenance identifies a public source repository and commit, auditors can inspect the Dockerfile and build scripts to confirm the image contains the claimed model weights and nothing else.

#### Source code audit of inference images

The Sigstore provenance chain connects each image digest to a source repository and commit. To close the gap completely, the inference engine image source code must be auditable to confirm that:

1. **The inference engine loads weights from the declared path**: The container entrypoint or startup script specifies a model directory that matches the volume mount or embedded weights.
2. **Runtime weight substitution is blocked**: The inference engine does not download alternative weights at runtime, override the model path via unmeasured environment variables, or accept model paths from external API calls.
3. **The model revision is pinned**: If the image embeds a HuggingFace model, the Dockerfile pins the exact revision hash (for example, `huggingface-cli download meta-llama/Llama-3.1-70B --revision abc123`).

Because dstack is open source ([Dstack-TEE/dstack](https://github.com/Dstack-TEE/dstack)) and its base image builds reproducibly ([Dstack-TEE/meta-dstack](https://github.com/Dstack-TEE/meta-dstack)), the runtime environment is auditable. Building the inference and model images from public source with Sigstore provenance completes the chain.

#### Provider requirements

To adopt this path, providers must:

1. **Reference model weight images by digest** in the Docker Compose manifest rather than by mutable tags.
2. **Sign model weight images with Sigstore** using keyless (Fulcio OIDC) signing from CI/CD, with SLSA provenance attestations logged in Rekor.
3. **Build model weight images from public, auditable source** that downloads weights by pinned revision hash. Tinfoil's [`modelwrap`](https://github.com/tinfoilsh/modelwrap) tool can create model weight container images suitable for this purpose.
4. **Keep model identity unambiguous** in the compose manifest, either through a dedicated model image or a clearly structured combined image whose Dockerfile identifies the embedded model.

### dm-verity attested model volumes (Tinfoil V3)

Tinfoil's V3 attestation uses [`modelwrap`](https://github.com/tinfoilsh/modelwrap) to create a read-only dm-verity volume containing model weights and compute a Merkle tree root hash over the volume contents. This root hash is pinned in `tinfoil-config.yml`, whose SHA-256 is embedded in the kernel command line (measured into RTMR2 for TDX, or the launch measurement for SEV-SNP).

At runtime, the CVM mounts the model volume read-only with dm-verity enabled. The kernel validates every 4 KB block read against the Merkle tree root hash. A tampered block causes an I/O error and inference fails. All disks are mounted read-only with a ramdisk for ephemeral data, preventing runtime weight substitution.

The full authentication chain is: Sigstore bundle → code measurements → RTMR2 → kernel cmdline → config hash → dm-verity root hash → model weight volume. To verify this chain, a remote verifier must validate the Sigstore bundle, confirm that the enclave quote's code measurements match the bundle, and receive that quote from the enclave that actually runs the model rather than from a routing proxy.

This approach provides stronger runtime guarantees than compose-attested images because the kernel cryptographically validates every block of model data as it is read. The `modelwrap` tool and dm-verity volume pattern are not Tinfoil-specific: dstack providers can adopt the same mechanism by building dm-verity model volumes, pinning their root hashes in the compose manifest or a measured configuration file, and mounting them read-only inside the CVM.

### IMA manifest verification (requires provider API enrichment)

#### Background: Linux IMA in Confidential Computing

The Linux kernel's [Integrity Measurement Architecture (IMA)](https://www.redhat.com/en/blog/how-use-linux-kernels-integrity-measurement-architecture) measures (hashes) files before they are accessed for read or execution. IMA maintains a runtime measurement list and, when bound to trusted hardware, an aggregate integrity value over that list. The subsystem has been part of the Linux kernel since version 2.6.30 and consists of three features:

- **IMA-Measurement**: Collects SHA-256 (or SHA-384) hashes of files as they are opened, stores them in a kernel-maintained measurement log at `/sys/kernel/security/ima/ascii_runtime_measurements`, and extends the aggregate hash into a hardware register (TPM PCR or TDX RTMR).
- **IMA-Appraisal**: Compares a file's runtime hash against a known-good value stored as an extended attribute (`security.ima`), denying access on mismatch.
- **IMA-Audit**: Logs file hashes to the system audit log for forensic analysis.

IMA is policy-driven. The `tcb` (Trusted Computing Base) policy measures all executables, all files `mmap`'d for execution (shared libraries), all kernel modules, all firmware, and all files opened by root. Custom policies restrict measurement to specific paths, file owners, or filesystem types. See the [IMA documentation](https://ima-doc.readthedocs.io/en/latest/ima-concepts.html) and [Keylime's runtime integrity monitoring guide](https://keylime-docs.readthedocs.io/en/latest/user_guide/runtime_ima.html) for policy configuration details.

#### IMA in Intel TDX Trust Domains

Traditional IMA uses a TPM to store the aggregate integrity value. Intel TDX VMs do not have a TPM, so Intel's [IMA-TDX integration](https://www.intel.com/content/www/us/en/developer/articles/community/runtime-integrity-measure-and-attest-trust-domain.html) replaces the TPM PCR extend path with an `ima_rtmr_extend` function that extends SHA-384 measurements (the only hash algorithm supported by TDX RTMRs) into TDX RTMRs. Event logs are stored in the Confidential Computing Event Log (CCEL) table, and the aggregate measurement is extended into an RTMR — typically RTMR3 for runtime events.

Because the IMA measurement list inside a TDX VM is hardware-bound, a remote verifier can fetch the TDX quote and replay the IMA event log to confirm that the aggregate matches the hardware-attested RTMR value. Any tampering with the event log — adding, removing, or modifying entries — causes a mismatch with the RTMR.

Intel's [Container Integrity Measurement Agent (CIMA)](https://github.com/cc-api/container-integrity-measurement-agent), part of the Confidential Cloud-Native Primitives effort, extends this model to container-level measurements in TDX environments, providing per-container measurements, event logs, and CC reports.

#### How IMA verifies model weights

If a provider enables IMA inside its TDX inference CVM and exposes the IMA measurement log through its attestation evidence API, a remote verifier can:

1. **Fetch the IMA measurement log** from the provider's attestation evidence endpoint alongside the TDX quote and event log.
2. **Replay the IMA log** to recompute the aggregate hash and verify it matches the RTMR value in the hardware-attested TDX quote, proving the log has not been tampered with.
3. **Search the IMA log for model weight file entries**: When the inference engine (vLLM, SGLang) opens model weight files (`.safetensors` shards, `config.json`, `tokenizer.json`), IMA records their SHA-256 or SHA-384 hashes in the measurement log.
4. **Compare model file hashes against HuggingFace reference values**: Independently fetch `model.safetensors.index.json` and shard metadata from HuggingFace for the declared model and revision, compute expected hashes, and verify they match the IMA-measured values.
5. **Reject the session** if any model weight file hash mismatches the expected reference or if expected model files are absent from the IMA log.

This approach provides **hardware-attested runtime file integrity** through the existing attestation evidence channel, without requiring privileged server-side filesystem access.

#### IMA policy requirements for weight verification

The IMA policy inside the inference CVM must measure the model weight directory. A minimal custom policy includes:

```
# Measure all files read by the inference engine user
measure func=FILE_CHECK uid=1000
# Or more targeted: measure files under the model directory
measure func=FILE_CHECK fowner=1000 dir=/models/
```

The built-in `tcb` policy also captures root-opened files, but a targeted policy reduces log size and focuses on security-relevant files.

#### Current barriers

No hosted TEE inference provider exposes IMA measurement logs in its attestation evidence API:

1. **dstack does not enable IMA by default**: The dstack base image kernel compiles in IMA support, but loads no IMA policy at boot. Enabling IMA requires adding `ima_policy=tcb` (or a custom policy) to the kernel command line, which changes `RTMR2`.
2. **No evidence API endpoint for IMA logs**: Providers would need to expose `/sys/kernel/security/ima/ascii_runtime_measurements` alongside the TDX quote.
3. **Log size**: The `tcb` policy measures every file opened by root, producing thousands of entries for system libraries and configuration files in addition to model weights. Although manageable (Keylime handles IMA logs at scale), verifiers need bounded, efficient parsing.
4. **RTMR coordination**: Intel's IMA-TDX integration extends RTMR3, which dstack already uses for compose hash and instance ID events. Providers must coordinate event log formats so dstack runtime events and IMA measurements coexist in RTMR3, or allocate a separate register.

### Comparing the Viable Approaches

These three paths are architectural alternatives suited to different provider deployment models rather than a single linear sequence:

| Property | Compose-attested model image | dm-verity attested volume | IMA manifest verification |
|----------|------------------------------|---------------------------|---------------------------|
| Proves model weights on disk | Yes (image contains weights) | Yes (block-level Merkle tree) | Yes (runtime file hashes) |
| Proves weights read by engine | No (proves image deployment, not runtime load) | Block-level (every 4 KB read validated by kernel) | File-level (measures files as opened for read) |
| Provider API / kernel changes | Minimal (add model image digest to compose, sign in Sigstore) | Moderate (build dm-verity volumes, pin root hash in measured config, expose backend quote) | Significant (enable IMA in kernel, expose log in API, coordinate RTMR usage) |
| Requires source code audit | Yes (Dockerfiles and inference entrypoint scripts) | No (dm-verity enforced by kernel) | No (file hashes compared directly against reference) |
| Runtime substitution prevention | Depends on container configuration | Yes (read-only mount, kernel-enforced) | No (measures access; does not block) |
| Granularity | Per-image (all weights as one unit) | Per-block (4 KB Merkle tree) | Per-file (individual weight shard hashes) |
| Readiness | Existing dstack/Sigstore tooling; needs provider adoption | Implemented in Tinfoil V3; pattern reusable by dstack | Kernel support exists; needs provider enablement and API |

**Suitability by deployment model:**

- **Dstack providers seeking immediate adoption without kernel or API changes:** Compose-attested model images require only adding Sigstore-signed model weight images (for example, built with `modelwrap`) to the Docker Compose manifest.
- **Providers that control the CVM image and can expose backend enclave quotes:** dm-verity attested model volumes provide the strongest runtime enforcement (kernel-enforced read-only block integrity) and eliminate the need to audit inference engine download paths.
- **Deployments where weights cannot be packaged into static images or volumes:** IMA manifest verification provides per-file runtime visibility over dynamically staged weight files once the provider enables IMA and exposes the log in its attestation API.

### Evaluated Approaches That Do Not Close the Gap

The following three approaches are frequently proposed for model weight verification, but each is insufficient on its own, relies on closed-source or nonexistent protocols, or faces practical barriers that prevent use as a primary authentication mechanism.

#### Independent HuggingFace baseline computation

A verifier can independently compute expected model reference data from HuggingFace:

1. Resolve the model name and revision from provider metadata or configuration.
2. Fetch `model.safetensors.index.json` from HuggingFace for the exact revision.
3. Compute SHA-256 hashes of config files and the safetensors index.
4. Store those hashes as expected reference values.

This does not verify what is actually loaded on the provider (external clients have no filesystem access). It supplies only a **reference baseline** that must be paired with an attestation channel such as IMA manifests or compose-attested images.

#### Per-token output binding

If inference engines exposed a standardized per-token verification hash that clients can independently recompute, clients could verify that each token originated from the claimed model. This requires:

1. A published, open specification for the hash algorithm.
2. Inputs derivable by the client (model name, revision, token text, client nonce).
3. No dependency on server-side secrets.

No provider offers an open, client-verifiable protocol today. Chutes' `cllmv` is the closest existing implementation, but uses closed-source native libraries and validator-only session keys. In theory, if Chutes published the `cllmv` algorithm specification (or open-sourced `chutes-aegis.so` / `chutes-aegis-verify.so`), exposed a client-derivable session key and `sub` construction from public data, and enabled `cllmv` enforcement for TEE instances, external clients could validate per-token proofs. Without those protocol and trust-model changes, `cllmv` cannot close the gap.

#### Reproducible inference verification

Both SGLang and vLLM have added **batch-invariant inference** modes that aim to make LLM output deterministic regardless of concurrent server load. In theory, if a provider runs its inference engine in deterministic mode, a remote verifier could send a random token sequence (to avoid caching or memorization shortcuts) with a fixed seed to both a known-good attested reference instance and a target provider, then check for token-for-token identical output through the standard OpenAI-compatible chat completions API.

**SGLang deterministic inference** (sources: [SGLang deterministic inference blog post](https://www.lmsys.org/blog/2025-09-22-sglang-deterministic/), [tracking issue](https://github.com/sgl-project/sglang/issues/10278), [SGLang docs](https://docs.sglang.ai/advanced_features/deterministic_inference.html)):

SGLang (>= 0.5.3) supports deterministic inference via the `--enable-deterministic-inference` server flag. Building on [Thinking Machines Lab's batch-invariant operators](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/), SGLang replaces RMSNorm, matrix multiplication, and attention reductions with batch-invariant kernels using fixed reduction split sizes so floating-point addition order stays constant across batch sizes.

- **Attention backends**: FlashInfer, FlashAttention 3 (FA3), and Triton are supported; radix cache support varies (FA3 and Triton support it; FlashInfer does not yet).
- **Non-greedy sampling**: Uses a per-request `sampling_seed` parameter (distinct from the OpenAI `seed`, default 42) with Gumbel-noise sampling for reproducible temperature > 0 outputs.
- **Model coverage**: Initially dense models (Qwen3-8B, Llama-3.1-8B), later expanded to some MoE models (Qwen3-30B-A3B, DeepSeek-V3); quantized models (FP8, NVFP4) and speculative decoding remain work in progress.
- **Tensor parallelism**: TP1 and TP2 are deterministic; larger TP configurations require deterministic all-reduce kernels (NVLink-Sharp on NVIDIA) and had open bugs on Blackwell TP4 ([#11513](https://github.com/sgl-project/sglang/issues/11513)).
- **Performance overhead**: ~25–45% throughput reduction compared to non-deterministic mode (CUDA graphs reduce this substantially, achieving a 2.8x speedup over non-graph deterministic mode).
- **Hardware**: NVIDIA GPUs; AMD ROCm via Triton.

**vLLM batch invariance** (sources: [vLLM reproducibility docs](https://docs.vllm.ai/en/latest/usage/reproducibility/), [batch invariance docs](https://docs.vllm.ai/en/latest/features/batch_invariance/), [tracking issue](https://github.com/vllm-project/vllm/issues/27433), [example](https://github.com/vllm-project/vllm/blob/52358e6e192aeae73dd3764046c98fc4b156ea83/examples/features/batch_invariance/reproducibility_offline.py)):

vLLM provides `VLLM_ENABLE_V1_MULTIPROCESSING=0` (offline single-process scheduling only) and `VLLM_BATCH_INVARIANT=1` (offline and online serving using batch-invariant kernels).

- **Hardware requirement**: NVIDIA compute capability 9.0+ only (H100, H200, B100, B200), excluding A100 and consumer GPUs.
- **Seed handling**: vLLM V1 defaults `seed` to 0 and accepts a `seed` parameter in the OpenAI-compatible request body.
- **Model support**: Tested on DeepSeek-V3/R1, Qwen3 (dense and MoE), Qwen2.5, Llama 3, GPT-OSS, and Mistral; other models are unvalidated.
- **Same-hardware restriction**: Reproducibility is guaranteed only on identical hardware and the same vLLM version.
- **Feature status**: Beta, with ongoing work on Blackwell DeepGEMM, `TRITON_MLA`, `FLASHINFER_MLA`, and `torch.compile`.

**Why reproducible inference is not viable as a primary verification mechanism today:**

1. **Providers do not enable deterministic mode**: No hosted TEE inference provider is known to launch its engine with `--enable-deterministic-inference` or `VLLM_BATCH_INVARIANT=1`. Without those flags, `seed` controls only sampling randomness while the forward pass stays non-deterministic across batch sizes.
2. **Same-hardware requirement**: Determinism holds only across identical GPU SKUs, driver versions, and CUDA versions. For example, outputs generated on an H100 differ from a reference generated on an A100 even with deterministic mode enabled and identical weights, creating a combinatorial baseline matrix for verifiers.
3. **Engine version coupling**: Routine vLLM or SGLang upgrades change deterministic outputs even with identical weights because internal kernel implementations, tiling strategies, and numerical libraries evolve across versions, and current attestation evidence does not expose exact engine versions.
4. **Tensor parallelism sensitivity**: Production large-model deployments use TP > 1, where determinism is fragile—vLLM's batch-invariant custom all-reduce remains under active development and SGLang had open bugs on Blackwell TP4 ([#11513](https://github.com/sgl-project/sglang/issues/11513))—and different TP layouts produce different outputs on the same GPU SKU.
5. **Unattested launch flags**: Attestation covers container images rather than runtime CLI arguments, so a verifier cannot distinguish a non-deterministic launch from a substituted model.
6. **Model coverage gaps**: Quantized models (FP8, NVFP4), speculative decoding, and newer architectures lack universal deterministic support.
7. **Performance cost**: A 25–45% throughput penalty discourages voluntary provider adoption.
8. **MoE non-determinism**: Expert routing and expert-parallel (EP) communication remain less mature than dense-model determinism, and EP configurations remain unsupported.

**What would make reproducible inference viable as a secondary signal:** Providers would need to enable deterministic mode, bind the deterministic launch flag into TEE measurements (for example, in the compose manifest or container entrypoint), advertise deterministic capability, exact engine version, and GPU SKU in attestation evidence or `/v1/models` metadata, and absorb or narrow the throughput penalty. Even then, confounding variables limit challenge-response comparison to a soft anomaly signal rather than a primary authentication check.

---

## References

- **Related gap documents**
  - [Sek8s Integrity Chain — Chutes Provider](sek8s_integrity.md) — Chutes measured boot, cosign admission, and watchtower/cllmv context

- **Linux IMA**
  - [How to use the Linux kernel's Integrity Measurement Architecture](https://www.redhat.com/en/blog/how-use-linux-kernels-integrity-measurement-architecture) (Red Hat, accessed 2026-04) — IMA overview
  - [IMA concepts documentation](https://ima-doc.readthedocs.io/en/latest/ima-concepts.html) (accessed 2026-04) — IMA policy and configuration
  - [Keylime runtime integrity monitoring](https://keylime-docs.readthedocs.io/en/latest/user_guide/runtime_ima.html) (accessed 2026-04) — IMA integration with remote attestation

- **IMA in Intel TDX**
  - [Runtime integrity measurement and attestation in Trust Domains](https://www.intel.com/content/www/us/en/developer/articles/community/runtime-integrity-measure-and-attest-trust-domain.html) (Intel, accessed 2026-04) — Intel IMA-TDX integration
  - [Container Integrity Measurement Agent (CIMA)](https://github.com/cc-api/container-integrity-measurement-agent) — Intel container-level TDX measurements

- **Sigstore and supply chain**
  - [Sigstore overview](https://docs.sigstore.dev/) (accessed 2026-04) — Keyless signing and transparency logging
  - [Signing with containers (Cosign)](https://docs.sigstore.dev/cosign/signing/signing_with_containers/) (accessed 2026-04) — Keyless container image signing
  - [Rekor transparency log](https://docs.sigstore.dev/logging/overview/) (accessed 2026-04) — Append-only transparency log
  - [Fulcio certificate authority](https://docs.sigstore.dev/certificate_authority/overview/) (accessed 2026-04) — OIDC-based code signing certificates

- **Dstack attestation**
  - [Dstack TDX attestation guide](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/docs/attestation-tdx.md) — Full measurement derivation
  - [dstack-mr tool](https://github.com/Dstack-TEE/dstack/tree/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-mr) — Reproducible measurement computation
  - [meta-dstack reproducible build](https://github.com/Dstack-TEE/meta-dstack) — Dstack base image build system
  - [Dstack-TEE/dstack](https://github.com/Dstack-TEE/dstack) — Dstack source code

- **Tinfoil model weight tooling**
  - [modelwrap](https://github.com/tinfoilsh/modelwrap) — Tool for creating dm-verity model weight images

- **Chutes verification systems**
  - [`chutesai/chutes-api/watchtower.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/watchtower.py#L80-L97) — Chutes watchtower source (`load_chute_instances` TEE exclusion on line 92)
  - [`chutesai/chutes-api/api/chute/util.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/chute/util.py#L953-L1053) — Chutes validator `cllmv` verification and TEE exemption (`#L1037-L1053`, `#L1308-L1315`)
  - [`chutesai/cllmv/src/cllmv/base.py`](https://github.com/chutesai/cllmv/blob/e7c14d3e67028f2e89f65f6b68989a87668c6be7/src/cllmv/base.py) — Chutes per-token LLM verification `ctypes` wrapper

- **Deterministic inference**
  - [SGLang deterministic inference blog post](https://www.lmsys.org/blog/2025-09-22-sglang-deterministic/) (LMSYS, 2025-09-22)
  - [SGLang deterministic inference tracking issue](https://github.com/sgl-project/sglang/issues/10278)
  - [SGLang deterministic inference docs](https://docs.sglang.ai/advanced_features/deterministic_inference.html) (accessed 2026-04)
  - [Thinking Machines Lab batch-invariant operators](https://thinkingmachines.ai/blog/defeating-nondeterminism-in-llm-inference/) (accessed 2026-04)
  - [vLLM reproducibility docs](https://docs.vllm.ai/en/latest/usage/reproducibility/) (accessed 2026-04)
  - [vLLM batch invariance docs](https://docs.vllm.ai/en/latest/features/batch_invariance/) (accessed 2026-04)
  - [vLLM batch invariance tracking issue](https://github.com/vllm-project/vllm/issues/27433)
  - [vLLM reproducibility example](https://github.com/vllm-project/vllm/blob/52358e6e192aeae73dd3764046c98fc4b156ea83/examples/features/batch_invariance/reproducibility_offline.py)
  - [SGLang Blackwell TP4 issue](https://github.com/sgl-project/sglang/issues/11513)

---

## Teep Status

The captured Venice replay fixtures for [dstack GLM Flash](../../internal/integration/testdata/venice_december/dstack/report.txt)
and [ACI compatibility GLM 5.3](../../internal/integration/testdata/current/venice_aci/report.txt)
both allow the failed `measured_model_weights` check. Neither report supplies hashes for the loaded weights, and quote verification cannot identify them.

Teep returns `Fail` for `measured_model_weights`, with detail `"no model weight hashes"`, for every active provider today. On 2026-11-14, the factor failed (allowed by default) on all 100 models that returned a report across seven providers; five additional models returned an attestation error and no report.

### Per-provider status

| Provider | Weight auth mechanism | Available to teep? | Status |
|----------|----------------------|-------------------|--------|
| Venice (dstack and ACI/1) | None | N/A | `Fail`: "no model weight hashes" |
| Nearcloud (dstack) | None | N/A | `Fail`: "no model weight hashes" |
| Neardirect (dstack) | None | N/A | `Fail`: "no model weight hashes" |
| Chutes (sek8s) — watchtower | SHA256 weight file probing, random byte range spot-checks | No (server-side only, TEE-excluded) | `Fail`: "no model weight hashes" |
| Chutes (sek8s) — cllmv | Per-token HMAC binding model+revision | No (closed-source, TEE-exempt) | `Fail`: "no model weight hashes" |
| Phala Cloud | None | N/A | `Fail`: "no model weight hashes" |
| NanoGPT | None | N/A | `Fail`: "no model weight hashes" |
| Tinfoil (`tinfoil_v3_cloud`) | dm-verity root hash in attested config → Sigstore bundle | No: the router carries no backend quote | `Fail`: "no model weight hashes" |
| Tinfoil (`tinfoil_v3_direct`) | dm-verity root hash in attested config → Sigstore bundle | Yes, with a backend quote | Disabled since 2026-11-12. When enabled, `measured_model_weights` is enforced and passes only when the backend quote, Sigstore bundle, and code measurements all verify |

### Underlying compose-chain verification status in teep

The dstack compose checks establish parts of the image history. They cannot prove which weights the host loaded.

- **TDX quote and compose binding:** Verified today, including constant-time comparison (`subtle.ConstantTimeCompare`) of `MRCONFIGID` against `0x01 || SHA256(app_compose)`.
- **Base image measurements (`MRTD`, `MRSEAM`, `RTMR0`–`2`):** Checked under `tee_measurement` (allowed to fail by default for Nearcloud and Neardirect), `tee_hardware_config`, and `tee_boot_config` (both allowed to fail by default). On 2026-11-14, `tee_boot_config` failed on every Nearcloud, Neardirect, and Venice dstack model.
- **Sigstore and Rekor verification.** `sigstore_verification` checks log coverage under image policy. The [publisher verification defect](../providers/near/near_attestation.md#teep-publisher-verification-defect) leaves the Fulcio chain and signed subject unverified. Policy can also permit missing DSSE verification. Even a matching log entry cannot establish that a trusted publisher signed the running image. On 2026-11-14, `sigstore_verification` failed on every Nearcloud, Neardirect, and Venice dstack model.
- **Enforcement trigger:** `measured_model_weights` remains `Fail` for `tinfoil_v3_cloud` until the router carries a quote of the backend enclave that runs the model, and remains `Fail` for every other active provider until one of the viable remediation paths is adopted and exposed to clients.
