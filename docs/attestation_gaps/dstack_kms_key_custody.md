# Dstack KMS Key Custody: Unverified Key-Release Authority and Shared Secrets

Verifying a dstack inference machine's hardware quote and container configuration does not prove that its signing, end-to-end encryption (E2EE), or backed-up TLS private keys stay exclusive to the machines a client inspected. In NEAR's live fleet, every reachable inference model shares one application identity, so any single model CVM can derive every other model's keys; until providers isolate keys and publish verifiable evidence of the key management service and its authorization policy, key secrecy depends on trusting that service, its governance, and every machine under the same application identity out of band.

## The Problem

In dstack deployments, inference machines do not generate their own independent signing or encryption keys. Instead, every replica of an application requests deterministic keys from an external key management service (KMS), which verifies the machine's hardware quote and asks an external authorization backend whether that software release is allowed. Some deployments (such as NEAR's TLS sidecar) also back up a shared TLS private key to external object storage (S3) with unauthenticated encryption under a KMS-derived key, placing TLS keys under the same shared custody boundary.

Deterministic shared keys and backed-up TLS certificates provide horizontal scaling, key persistence across restarts, and certificate rate-limit management, at the cost of leaving KMS identity and authorization policy unattested and allowing any replica or co-located model under the same application identity to derive identical decryption and signing keys. The remediations below preserve horizontal scaling and availability without sharing static secrets across an entire fleet or hiding key-release governance from clients.

When a client runs every check available today against the inference machines, the user keeps proof that the inspected machines ran expected software on real confidential hardware, but cannot verify that only those inspected machines hold the decryption, signing, or backed-up TLS keys.

## Impact

The table below summarizes the gaps in this report and links each one to its impact breakdown and remediation:

| Gap | Risk | Remediation |
| --- | --- | --- |
| [Gap 1: Unverified KMS identity & config](#gap-1-unverified-key-management-service-identity-and-configuration) | KMS runs outside confidential hardware or in dev mode | Attest KMS & pin root ([Baseline 2](#baseline-2-publish-dstack-kms-getmeta-evidence-and-pin-the-kms-root)); drop KMS E2EE ([Path A](#path-a-ephemeral-per-instance-e2ee-keys-remove-dstack-kms-from-e2ee)) |
| [Gap 2: Unverified key-release policy](#gap-2-unverified-authorization-policy-and-unauthorized-container-releases) | Authorization backend approves modified containers or rogue KMS replicas | Drop KMS E2EE ([Path A](#path-a-ephemeral-per-instance-e2ee-keys-remove-dstack-kms-from-e2ee)); on-chain timelocked policy ([Path B](#path-b-keep-shared-kms-e2ee-keys-constrain-dstack-kms-in-the-tcb)) |
| [Gap 3: Shared keys across replicas & models](#gap-3-shared-keys-across-replicas-and-models-hide-unlisted-key-holders) | Unlisted replica or co-located model derives identical static keys | Ephemeral E2EE ([Path A](#path-a-ephemeral-per-instance-e2ee-keys-remove-dstack-kms-from-e2ee)) & TLS ([Baseline 1](#baseline-1-keep-tls-private-keys-ephemeral-in-cvm-ram-remove-s3-backup)); isolate models ([Path B](#path-b-keep-shared-kms-e2ee-keys-constrain-dstack-kms-in-the-tcb)) |

Each gap below identifies what is exposed, who can exploit it, how the attack works, what limits the attack today, and where current controls fall short.

### Gap 1: Unverified Key Management Service Identity and Configuration

- **Exposure:** The master secrets from which every application's signing, encryption, and TLS-backup encryption keys are derived, enabling decryption of customer traffic, active TLS impersonation (when paired with read access to the encrypted TLS backup), and forgery of model signatures.
- **Attacker:** An operator who controls the key management service host or deployment configuration, or an attacker who compromises that service.
- **Attack:** Run the key management service outside confidential hardware, run it in a permissive development configuration, or export its master keys to an unauthorized replica.
- **Current controls:** None at the client.
- **Control gap:** The inference machine's hardware report only names the key provider's public identity; clients have no independent verification of the key management service's own hardware attestation, production configuration, or authorized replicas, so trusting issued keys rests on trusting the operator's deployment.

### Gap 2: Unverified Authorization Policy and Unauthorized Container Releases

- **Exposure:** The exact same shared signing, encryption, and TLS-backup encryption keys held by the legitimate inference machines, allowing passive decryption of traffic, active TLS impersonation (with read access to the encrypted TLS backup), or forged responses without modifying any inspected machine.
- **Attacker:** The holder of the authorization policy or governance key that approves which software releases may receive an application's keys, or an attacker who compromises the authorization webhook.
- **Attack:** Approve a modified container configuration for the same application identity or approve an unauthorized key management replica to receive a key handover.
- **Current controls:** The key management service blocks hardware debug mode.
- **Control gap:** Software-release approval is delegated to an external authorization backend whose policy clients do not inspect or enforce; even if every inspected inference machine runs audited software, an unverified authorization policy allows another machine running different software to receive identical keys.

### Gap 3: Shared Keys Across Replicas and Models Hide Unlisted Key Holders

- **Exposure:** Full ability to decrypt traffic encrypted for the application — and for any other model deployed under the same application identity — recover backed-up TLS keys where S3 access is shared, and produce valid signatures indistinguishable from any listed replica.
- **Attacker:** An operator or attacker with access to any single machine that legitimately or illegitimately received the application's shared key (including a replica of a different model sharing the same application identity).
- **Attack:** Run an unlisted machine under the same application identity, extract keys from one compromised replica, or request another model's key path from a compromised machine running under the same application identity.
- **Current controls:** None.
- **Control gap:** Any unlisted replica that passes the authorization policy receives the same static, deterministic application key across restarts and replicas, and no client-visible inventory proves that listed machines are the only holders. Furthermore, because the local guest agent derives per-model keys by mixing only the caller-supplied path into the application key, deploying multiple models under one shared application identity allows any model's machine to derive every other model's E2EE, OHTTP, and signing keys. Compromising one replica of any model under that shared identity, the key management service, or its authorization backend compromises key secrecy for every replica and every model sharing that identity until the application's key version or identity rotates, and decrypts all previously recorded E2EE requests (plus responses under E2EE v4 and model-terminated OHTTP; v1–v3 responses are encrypted to the client's key).

**Secondary security exposure (unauthenticated S3 TLS backup and rollback):** Where a deployment backs up TLS private keys to S3 with unauthenticated encryption and unpacks the archive without checking whether archive extraction succeeded, the archive has no integrity check at all: any party with write access to the bucket can tamper with the encrypted archive before an instance unpacks it (leaving a corrupt unpack logged as success), or restore an older genuine archive to roll back a retired key (which authenticated encryption alone would not stop), even without KMS access.

### Operational Impact

- Security-conscious customers cannot distinguish between an environment where keys stay locked to audited container releases inside a hardware-protected key service and one where a private authorization service or development setting can release keys freely.
- Key rotation after a suspected replica compromise requires rotating the shared application key version across all replicas — and across every other model sharing that application identity — rather than retiring a single machine's ephemeral key; when an operator does not rotate the shared application identity or key epoch after an inference-server compromise, clients cannot rule out persistent compromise of active fleet keys.
- Independent auditors must inspect the key management service deployment and its authorization policy out of band, because inference attestation responses alone do not carry that evidence.
- Sharing one backed-up TLS key across replicas prevents clients from pinning TLS to a single machine.

---

## Technical Background

### Dstack Key Hierarchy and Derivation

In dstack, application workloads do not generate long-lived signing or encryption keys from local randomness in production. Instead, a separate `dstack-kms` service holds epoch root keys (`root-ca.key` and `root-k256.key`) inside its own Confidential Virtual Machine (CVM) and derives deterministic per-application keys from `(kms_root, app_id, app_epoch)`. Inside the CVM, the local guest agent then derives per-`key_path` workload keys from the application's key material.

```text
dstack-kms CVM (holds epoch root-ca.key + root-k256.key)
  |
  |  1. Booting CVM presents TDX quote over RA-TLS
  |  2. dstack-kms verifies quote + TDX debug bit + OS image hash
  |  3. dstack-kms queries auth_api (Webhook -> on-chain contract or policy server)
  |  4. If authorized, derives deterministic app key for app_id
  v
Inference CVM (replica 0, replica 1, ..., replica N - same app_id)
  |
  |  Local guest agent serves get_key("{model}/ed25519-signing-key", "signing")
  v
Shared ECDSA, Ed25519, E2EE (ECIES / X25519), and OHTTP HPKE keys
```

Because every replica of an application runs under the same `app_id` and requests the same deterministic key path, every replica receives identical signing, E2EE, and OHTTP keys. Moreover, because `guest-agent`'s `get_key` ([guest-agent/src/rpc_service.rs:778-805](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/guest-agent/src/rpc_service.rs#L778-L805)) mixes only the caller-supplied `path` into the `app_id` key, any two models deployed under the same `app_id` share one key-derivation domain and can derive each other's keys by requesting the other model's path. (In `derive_app_keys`, `dstack-kms` mixes `instance_id` into the disk encryption key at [kms/src/main_service.rs:465-474](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L465-L474), so disk keys differ per instance while signing, E2EE, and OHTTP keys are shared.) Sharing these keys supports stateless scale-out and key persistence across restarts without storing raw secrets on untrusted host disks.

### How Workloads Reuse Derived Keys

In NEAR AI's dstack CVM stack (`inference-proxy` on inference CVMs and `cvm-ingress` on the `cloud-api` gateway CVM), workloads derive shared signing, encryption, and TLS-backup keys from `dstack-kms`:

| Purpose | Key Material | Derivation Path |
| --- | --- | --- |
| ECDSA response signing & ECIES E2EE | `secp256k1` private key | `get_key("{model_name}/ecdsa-signing-key", "signing")` |
| Ed25519 response signing | Ed25519 32-byte seed | `get_key("{model_name}/ed25519-signing-key", "signing")` |
| X25519 E2EE (v1-v4) | `SHA-512(ed25519_seed)[..32]` (RFC 7748 clamped) | Derived from Ed25519 signing seed |
| Per-model OHTTP (HPKE) | X25519 HPKE keypair | HPKE `DeriveKeyPair(ed25519_seed)` |
| `cvm-ingress` TLS backup encryption | AES-256-CBC passphrase (first 64 hex chars) | `GetKey?path=/ingress/cert-encryption` |

In `cloud-api`, the gateway derives its own signing keys from `dstack-kms` at `/signing-key/ed25519` and `/signing-key/ecdsa` ([crates/services/src/attestation/keys.rs:12-13](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/services/src/attestation/keys.rs#L12-L13)).

### RTMR3 Key-Provider Binding

When a dstack CVM boots and obtains keys from `dstack-kms`, dstack records a `key-provider` event in RTMR3 containing the KMS CA public key (for example, `{"name":"kms","id":"30593013..."}`). Replaying RTMR3 against the CVM's TDX quote (see [dstack_integrity.md](dstack_integrity.md#rtmr3-replayable-from-event-log-already-verified)) binds the CVM's keys to that KMS CA public key, but does not by itself prove what code `dstack-kms` ran or what policy governed key release.

---

## Detailed Gap Analysis

### 1. What `dstack-kms` Enforces Locally vs. What It Delegates

Source inspection of `Dstack-TEE/dstack` (`f76d3436`) separates local checks enforced by the `dstack-kms` binary from policy checks delegated to `auth_api`:

- **Enforced locally by `dstack-kms`:**
  - **TDX debug bit rejection:** `validate_tcb` in [dstack-attest/src/attestation.rs:2680-2685](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-attest/src/attestation.rs#L2680-L2685) checks `report.td_attributes[0] & 0x01 != 0` and unconditionally rejects debug-mode TDX quotes (`"Debug mode is not allowed"`).
  - **OS image hash check:** `ensure_attestation_policy` in [kms/src/main_service.rs:935-941](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L935-L941) verifies the CVM's OS image hash against its quote and event log.
  - **Attested RPC cert (default on):** `kms.toml` defaults `attest_rpc_cert = true` ([kms/kms.toml:81-87](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/kms.toml#L81-L87)).
- **Delegated to `auth_api`:**
  - **Self-authorization (`enforce_self_authorization = true`):** `get_app_key` calls `ensure_self_allowed` ([kms/src/main_service.rs:802-830](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L802-L830), called at [line 971](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L971)), which queries `auth_api.authorize_kms` for `Operation::KmsServe` (`AuthApi::Dev` approves it unconditionally at [upgrade_authority.rs:409-419](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service/upgrade_authority.rs#L409-L419)).
  - `get_app_key` ([kms/src/main_service.rs:964-999](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L964-L999)) sends the caller's verified `BootInfo` (`app_id`, `compose_hash`, `os_image_hash`, `mr_aggregated`, `instance_id`, `device_id`, `tcb_status`, `advisory_ids`) to `auth_api.authorize_app`.
  - `AuthApi` supports two modes ([kms/src/config.rs:262-267](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/config.rs#L262-L267), [kms/src/main_service/upgrade_authority.rs:409-434](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service/upgrade_authority.rs#L409-L434)):
    - `AuthApi::Webhook`: POSTs `BootInfo` to an external HTTP URL (`authorizeApp` / `authorizeKms`). The external service or smart contract decides which `compose_hash`es and OS images are permitted for that `app_id`.
    - `AuthApi::Dev`: Unconditionally returns `authorized: true` for every `app_id` and `compose_hash`.
  - Key handover to onboarding KMS replicas (`handover_keys` in [kms/src/main_service.rs:663-698](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L663-L698), `ensure_kms_allowed` in [kms/src/main_service.rs:849-876](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L849-L876)) also delegates authorization of `Operation::KmsImportKeys` to `auth_api`, and exports every historical root epoch stored in the KMS keyring (`0..=latest`, lines 683–698).

### 2. Shared Key Reuse Across Model Replicas and Models

In `nearai/inference-proxy` (`71ab6d13`):

- `SigningPair::init` ([src/signing.rs:149-182](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/signing.rs#L149-L182)) calls `DstackClient::get_key` with paths `"{model_name}/ecdsa-signing-key"` and `"{model_name}/ed25519-signing-key"`.
- E2EE v1–v4 decryption reads `signing.ed25519.secret_bytes()` (converted to X25519 via `ed25519_secret_to_x25519`) and `signing.ecdsa.secret_key()` ([src/encryption.rs:778-787](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption.rs#L778-L787), [src/encryption_v4.rs:635-640](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption_v4.rs#L635-L640)).
- `OhttpGateway::new` derives the HPKE keypair deterministically from `signing.ed25519.secret_bytes()` ([src/ohttp_gateway.rs:9-33](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/ohttp_gateway.rs#L9-L33)).

Because the key path depends only on `model_name` and the KMS root depends only on `app_id`, every replica of that model holds identical signing, E2EE, and OHTTP private keys.

**Cross-model shared `app_id` and multi-model co-location in NEAR's fleet (checked-in captures, 2026-03-22 through 2026-11-21):** Checked-in captures show the **same** `app_id` (`2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b`, distinct from `cloud-api.near.ai`'s `app_id` `f550fdfb4eb8ad787c1bcd423f091cbb4a4431ae` in `current/nearcloud_gateway`) across at least eight NEAR models over eight months: Qwen3.5-122B-A10B (`neardirect_20260322_012908` at `f5e5d67c^`), GLM-5 and Qwen3-30B (`nanogpt_20260325_225022` at `4c940142^`), Qwen3.6-35B (`venice_e2ee-qwen3-6-35b-a3b_20260826_010746` at `e31fcaf7^`), GLM-5.3-flash (`neardirect_z-ai_glm-5.3-flash_20260909_201111` at [`5573a79c`](https://github.com/13rac1/teep/commit/5573a79c)), Qwen3.8-27B (`current/neardirect_near`, 2026-11-13), and DeepSeek-V4.1-Flash ([`near_compose_manager.json`](../../internal/attestation/testdata/near_compose_manager.json), 2026-11-21, with `os-image-hash` `3bb7d262…`). In addition, in the 2026-11-13 capture (`current/neardirect_near`), one CVM (instance `a8a25faa`) runs twelve model proxies (`proxy-glm53`, `proxy-qwen38-27b`, `proxy-whisper-large-v3`, `proxy-dsv41`, and others) launched by `compose-manager` from `prod/pack-small-models.yaml`, sharing one `dstack.sock` and one TD memory. Because `guest-agent`'s `get_key` ([guest-agent/src/rpc_service.rs:778-805](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/guest-agent/src/rpc_service.rs#L778-L805)) mixes only the caller-supplied path into the `app_id` key, any CVM under `2c0a0c96…` can derive the E2EE, OHTTP, and signing keys of every other model under that `app_id` (both co-located models and models on separate CVMs).

#### Case Study: Unrotated Shared Keys After NEAR AI's November 2026 SGLang RCE

On 9 November 2026 (updated 25 November 2026), NEAR AI disclosed that an attacker exploited a Remote Code Execution (RCE) vulnerability in SGLang to obtain code execution on one inference server and stated that *"on November 8, they could also have observed user requests being processed on the accessed server, including requests running in confidential mode"* ([NEAR AI Security Incident Report: SGLang Vulnerability](https://near.ai/blog/security-incident-report-sglang-vulnerability), fetched 2026-12-05; the advisory gives no start date for the SGLang server access, noting *"as early as November 8, 2026"* for two older agent servers). The advisory states that NEAR completed *"the rotation of all remaining credentials"*, without mentioning KMS, `app_id`s, model keys, or TLS certificates. Checked-in captures show that the shared inference-fleet `app_id` (`2c0a0c96cb6dbd659bf1446e2f3fce58172ff91b`) and KMS CA public key (`30593013…6c11682`) in the pre-incident `2026-09-09` capture (`neardirect_z-ai_glm-5.3-flash_20260909_201111` at [`5573a79c`](https://github.com/13rac1/teep/commit/5573a79c)) remained unchanged in the post-incident captures of `2026-11-13` (`current/neardirect_near`) and `2026-11-21` ([`near_compose_manager.json`](../../internal/attestation/testdata/near_compose_manager.json)).

Whether the attacker could extract keys depended on isolation inside the compromised CVM: if the SGLang container remained isolated from `/var/run/dstack.sock`, `inference-proxy`'s memory, and sibling services in the measured compose — note that `compose-manager` in the same compose mounts `dstack.sock` and `docker.sock`, runs with `pid: host` and `SYS_PTRACE`, and publishes port `8080` on the shared network (see [near_compose_manager.md](near_compose_manager.md)) — the attacker could observe only plaintext handled by SGLang during the intrusion. If the attacker reached `/var/run/dstack.sock` or those sibling containers inside that CVM, the shared `app_id` (unrotated as of 2026-11-21) and local CVM credentials would expose the following key material:

- **Model E2EE decryption keys (X25519 for v1–v4 and secp256k1 ECIES)** for every model sharing `app_id` `2c0a0c96…` (derived from `"{model_name}/ed25519-signing-key"` and `"{model_name}/ecdsa-signing-key"`).
- **Model-terminated OHTTP HPKE decryption keys** for every model sharing `app_id` `2c0a0c96…` (derived deterministically from each model's Ed25519 seed in `OhttpGateway::new`).
- **Model response-signing keys (Ed25519 and secp256k1 ECDSA)** for every model sharing `app_id` `2c0a0c96…`, allowing forged `provider_tee` signatures.
- **Wildcard TLS private key and DNS-01 credential on that CVM:** The captured model CVMs do not run `cvm-ingress` or S3 TLS backups (`cvm-ingress` with `S3_PREFIX=cloud-api-prod` runs in the captured `cloud-api` gateway compose under separate `app_id` `f550fdfb…`, which changed KMS root, `signing_address`, and `tls_cert_fingerprint` between the `2026-09-10` [`5573a79c`](https://github.com/13rac1/teep/commit/5573a79c) and `2026-11-13` [`9200d3d8`](https://github.com/13rac1/teep/commit/9200d3d8) captures). Instead, each model CVM runs `certbot-init` and `certbot` with a local `certs` volume holding its own private key for the wildcard `*.completions.near.ai` (valid for every model hostname) and receives `CLOUDFLARE_API_TOKEN` in `allowed_envs` for DNS-01 validation.

Remote clients cannot verify container isolation during a past intrusion; without rotating the shared `app_id` or KMS epoch (or moving to ephemeral per-instance keys under Path A), clients cannot rule out persistent compromise of active fleet keys.

In addition, on platforms without a platform instance binding (not GCP or AWS EC2, and on SEV-SNP even on GCP or AWS EC2, [line 3260](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L3260)), `measure_app_info` ([dstack-util/src/system_setup.rs:3238-3268](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L3238-L3268); see also [near_compose_manager.md](near_compose_manager.md#equal-td-measurements-do-not-prove-a-single-td)) derives a CVM's `instance_id` in RTMR3 from a host-supplied `instance_id_seed` whenever a key provider is configured — and on SEV-SNP even without a key provider (`((!disk_reusable) && !is_snp) || seed.is_empty()` at [line 3239](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L3239)) — so a host can start two CVMs with identical measurements—including `instance_id`—that receive the same derived keys.

#### TLS Private Key Backup via `cvm-ingress`

In `nearai/cvm-ingress` (`5654d298`), the co-located TLS sidecar — deployed in NEAR's `cloud-api` gateway compose (`f550fdfb…`, `S3_PREFIX=cloud-api-prod` in `current/nearcloud_gateway`), not in the model CVM compose (`2c0a0c96…`, which runs `certbot` with a local volume and per-CVM TLS keys) — extends `dstack-kms` key custody to TLS private keys and shares one certificate across every instance on the same S3 bucket and prefix:

1. `certbot` generates a P-256 ECDSA `privkey.pem` locally inside one CVM using `CLOUDFLARE_API_TOKEN` for ACME DNS-01 ([lib/certs.sh:85-112](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L85-L112)).
2. `cvm-ingress` derives `ENCRYPTION_KEY` from `dstack-kms` over `/var/run/dstack.sock` at `/ingress/cert-encryption` ([entrypoint.sh:19-33](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/entrypoint.sh#L19-L33) — one key per `app_id`, not per model or per prefix; only the S3 credentials limit bucket/prefix access) and encrypts `/etc/letsencrypt` with unauthenticated AES-256-CBC (`openssl enc -aes-256-cbc -salt -pbkdf2`, [lib/crypto.sh:4-18](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/crypto.sh#L4-L18)).
3. `cvm-ingress` uploads a single shared archive (`s3://${S3_BUCKET}/${S3_PREFIX}/certs.tar.enc`, default `S3_PREFIX=cvm-ingress` in [lib/validate.sh:21](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/validate.sh#L21); [lib/certs.sh:4](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L4), [lines 50–83](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L50-L83); [lib/s3.sh:4-16](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/s3.sh#L4-L16)) using IAM credentials, while sibling instances wait on a lock for another instance to provide it ([entrypoint.sh:60-86](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/entrypoint.sh#L60-L86)). (`inference-proxy` E2EE and signing keys are derived directly from `dstack-kms` and are not uploaded to S3.)

Scope of access and added attack surface:

- **AWS / S3 readers alone:** Receive encrypted ciphertext (`certs.tar.enc`), not plaintext `privkey.pem`, because `ENCRYPTION_KEY` is derived inside the CVM over `/var/run/dstack.sock` after RA-TLS with `dstack-kms`.
- **S3 writers (AWS, compromised S3 IAM credentials, or an operator):** Can modify `certs.tar.enc` ciphertext without detection before `pull_certs` decrypts and unpacks it directly into `/etc/letsencrypt` with `tar xf` ([lib/certs.sh:19-48](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L19-L48)), because `openssl enc -aes-256-cbc` provides no MAC or AEAD integrity check and `pull_certs` does not check the exit status of `tar xf` ([lib/certs.sh:42](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L42), still logging `"Certificates pulled and decrypted"` and returning `0` on a corrupt archive). The archive therefore has no integrity check at all, and an S3 writer can also restore an older genuine archive to bring back a retired TLS key (which AEAD alone would not stop).
- **`dstack-kms` / `auth_api` + S3 read access:** A compromised KMS or an unauthorized CVM approved by `auth_api` for that `app_id` with S3 read access can derive `ENCRYPTION_KEY`, decrypt `certs.tar.enc`, recover `privkey.pem`, and impersonate any endpoint sharing that pinned TLS SPKI. TLS 1.3 ephemeral key exchange still protects passively recorded past TLS sessions.
- **Shared SPKI across replicas:** On deployments using `cvm-ingress` with a shared bucket, prefix, and domain (such as `cloud-api.near.ai`), an SPKI pin identifies that shared key rather than a single machine. In NEAR's model fleet, checked-in captures (`neardirect_z-ai_glm-5.3-flash_20260909_201111` for i0 `375ce9c3…` and `near_tls_only/neardirect_z-ai_glm-5.3-flash_20260909_202322` for i1 `4066aed3…`, both at [`5573a79c`](https://github.com/13rac1/teep/commit/5573a79c)) show distinct `tls_cert_fingerprint` values per replica, because model CVMs run `certbot` locally instead of `cvm-ingress`.

### 3. Missing KMS Evidence in Inference Attestation

`dstack-kms` already exposes a read-only `GetMeta` RPC ([kms/src/main_service.rs:1130-1158](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L1130-L1158)) returning:

- `ca_cert` (whose DER public key matches `key_provider_info.id` in the workload's RTMR3) and `k256_pubkey`,
- `bootstrap_info` containing the KMS CVM's bootstrap TDX attestation binding `ca_pubkey` and `k256_pubkey`,
- `is_dev` and `allow_any_upgrade`,
- `kms_contract_address`, `chain_id`, `gateway_app_id`, and `app_auth_implementation`.

`GetMeta` is unsigned: `bootstrap_info.attestation` (`EpochRoot::attest()` in [kms/src/onboard_service.rs:959-968](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/onboard_service.rs#L959-L968), [lines 1399–1402](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/onboard_service.rs#L1399-L1402)) binds only `ca_pubkey` and `k256_pubkey`, while `kms_contract_address`, `chain_id`, `gateway_app_id`, and `app_auth_implementation` are copied from an unauthenticated `auth_api.get_info()` response ([kms/src/main_service.rs:1130-1158](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L1130-L1158)). Inference providers using dstack KMS do not currently return this KMS attestation bundle in model attestation reports. ACI/1 gateways include a KMS custody signature chain, but the ACI/1 specification defines no standard custody profile ([ACI/1 Specification, Gap 5](aci_specification.md#gap-5-no-standard-custody-profile)) and clients verify it against compiled-in KMS root and gateway app ID pins without verifying the KMS CVM quote or on-chain contract state at runtime (see [aci_gateway.md](aci_gateway.md#verifier-policy-and-enforcement-gaps)).

### 4. Compound Attack Scenario

1. A client fetches `/v1/attestation/report` for a model, verifies every listed instance's TDX quote, GPU quote, and `compose_hash`, and encrypts requests to the model's attested public key.
2. Separately, the `app_id`'s governance owner (or a compromised `AuthApi::Webhook`) authorizes a second, modified `compose_hash` under the same `app_id` — or authorizes an unauthorized KMS CVM for `KmsImportKeys`.
3. `dstack-kms` verifies the unauthorized CVM's non-debug TDX quote, receives `authorized: true` from `auth_api`, and derives the exact same signing and E2EE keys.
4. That CVM can decrypt any ciphertext addressed to the model key and sign valid responses without appearing in the client-inspected instance list.

---

## Remediation

Closing these gaps has three parts: stopping unnecessary S3 backups of TLS private keys, an independent KMS baseline whenever `dstack-kms` remains in use for any key (signing keys, disk encryption, or shared secrets), and two mutually exclusive architectural paths for E2EE confidentiality.

### Baseline 1: Keep TLS Private Keys Ephemeral in CVM RAM (Remove S3 Backup)

- **Provider side:** Stop encrypting and uploading `privkey.pem` to S3 via `cvm-ingress`. Generate each instance's TLS private key in CVM RAM on boot and request a per-instance certificate over ACME DNS-01 (using the `CLOUDFLARE_API_TOKEN` already provided to `cvm-ingress`). Even if a deployment chooses Path B and shares a TLS key across replicas via `dstack-kms`, `get_key` ([guest-agent/src/rpc_service.rs:778-805](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/guest-agent/src/rpc_service.rs#L778-L805)) derives deterministic Ed25519 or secp256k1 key bytes on every admitted replica rather than the P-256 ECDSA key that `cvm-ingress` requests with `certbot` ([lib/certs.sh:85-112](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L85-L112)); replicas can derive a deterministic P-256 TLS key from that KMS secret, submit a CSR (`certbot --csr`) for the derived P-256 key, and cache only the public certificate chain (`fullchain.pem`) externally without ever exporting `privkey.pem` to S3.
- **Avoiding ACME rate limits without S3 private-key backups:** Per-instance backend CVMs (`-iN`) each have their own hostname, avoiding shared-hostname ACME duplicate-certificate limits. Today, `cloud-api`'s `SpkiFingerprintVerifier::verify_server_cert` ([crates/inference_providers/src/spki_verifier.rs:162-169](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/spki_verifier.rs#L162-L169)) runs WebPKI validation before SPKI pinning, so backends need publicly trusted certificates unless `cloud-api` also adopts RA-TLS / SPKI-only verification for backend connections. For multi-replica public hostnames (such as `cloud-api.near.ai`), avoid duplicate-certificate caps by using an ACME CA without a duplicate-certificate cap, including a unique per-instance SAN alongside the shared hostname, or caching only the public `fullchain.pem` using the deterministic KMS P-256 CSR approach above.
- **Effect:** Generating TLS keys ephemerally in CVM RAM per instance removes `dstack-kms`, `auth_api`, and S3 from TLS private-key custody, eliminates unauthenticated archive decryption and S3 rollback, and restores per-instance TLS SPKI pinning. The deterministic KMS CSR variant removes S3 private-key export and unauthenticated archive decryption, but keeps `dstack-kms` and `auth_api` in TLS key custody and keeps TLS keys shared across replicas.

### Baseline 2: Publish `dstack-kms` `GetMeta` Evidence and Pin the KMS Root

- **Provider side:** Expose `dstack-kms` `GetMeta` (including `bootstrap_info.attestation`, `ca_cert`, `k256_pubkey`, `chain_id`, and `kms_contract_address`) alongside or inside `/v1/attestation/report`.
- **Verifier side:** Verify `bootstrap_info.attestation` (Intel DCAP chain, debug bit off, KMS OS image and `compose_hash`, subject to the same boot-measurement discovery requirement in [dstack_integrity.md](dstack_integrity.md)), match `ca_pubkey` to the model CVM's RTMR3 `key-provider` event, and pin the KMS root key.
- **Residual risk:** Baseline 2 proves that the root key was generated in a genuine bootstrapping KMS CVM, not what the serving KMS replica currently runs. `handover_keys` copies the original root's bootstrap attestation (and exports all historical root epochs `0..=latest`) to receiving replicas ([main_service.rs:683-698](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L683-L698)), so a replica's `GetMeta` returns that original bootstrap quote regardless of what the replica runs ([lines 1140–1144](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L1140-L1144)). `GetMeta` is also unsigned: `kms_contract_address` and `chain_id` come unauthenticated from `auth_api.get_info()`, `is_dev` and `allow_any_upgrade` come from one self-reported `is_dev()` bit, and `GetMeta` omits `enforce_self_authorization`, `attest_rpc_cert`, and opt-in non-TDX key-release switches (`sev_snp_key_release`, `aws_nitro_tpm_key_release`, `nitro_enclave_key_release` in [kms/kms.toml:88-106](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/kms.toml#L88-L106), [main_service.rs:786-799](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L786-L799)). Verifiers must therefore pin `(chain_id, kms_contract_address)` out of band (and match the contract's registered KMS root against `ca_pubkey`/`k256_pubkey`) or attest the serving KMS CVM with its `auth_api` configuration measured in its `compose_hash`, and audit which `compose_hash`es and `KmsImportKeys` replicas `auth_api` approves.

### E2EE Key Custody: Two Architectural Paths

Providers can close the E2EE key-custody gaps either by removing `dstack-kms` from E2EE decryption (Path A) or by keeping shared KMS-derived keys and constraining `dstack-kms` inside the Trusted Computing Base (Path B). These two paths are mutually exclusive for E2EE; providers moving E2EE off `dstack-kms` should implement Path A directly and skip Path B.

#### Path A: Ephemeral Per-Instance E2EE Keys (Remove `dstack-kms` from E2EE)

Removing `dstack-kms` from E2EE decryption requires fewer verification checks, restores per-instance selection and gateway forward secrecy (see [near_gateway_integrity.md](near_gateway_integrity.md#1-direct-endpoint-retirement-removes-per-instance-selection-and-direct-forward-secrecy)), and avoids the KMS policy and key-erasure measures in Path B:

- **Provider side (`inference-proxy`):** Generate short-lived ephemeral per-instance decryption keys inside each inference CVM's RAM (never requested from `dstack-kms` and never backed up to S3) for all model-terminated encryption modes (X25519 E2EE, model-terminated OHTTP HPKE, and ECIES if retained), require E2EE v3 or v4 (so `X-Client-Pub-Key` is bound and the gateway cannot substitute reply keys; note that `cloud-api` refuses both v3 and v4 on typed `/v1/responses` at [routes/responses.rs:120-142](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/api/src/routes/responses.rs#L120-L142) until updated; see [near_gateway_integrity.md](near_gateway_integrity.md#2-gateway-terminated-ohttp-default-e2ee-v1v2-acceptance-and-gateway-plaintext-exposure)), rotate and erase expired keys from memory periodically, restrict `/var/run/dstack.sock` `/GetQuote` access so only `inference-proxy` can request quotes binding the ephemeral key (dstack's `get_quote` at [guest-agent/src/rpc_service.rs:825-827](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/guest-agent/src/rpc_service.rs#L825-L827) quotes any `report_data` its caller sends, and `prod/pack-small-models.yaml` currently mounts `/var/run/dstack.sock` into multiple proxies with an nginx `/GetQuote` pass-through), and bind the ephemeral public key(s) in the instance's TDX `report_data` (packing a 32-byte hash of the instance's key bundle — covering `signing_address`, `tls_cert_fingerprint`, and the ephemeral E2EE key — alongside the 32-byte client nonce in the 64-byte `report_data` field; because `check_fingerprint_binding` in `cloud-api` [report_data.rs:69-90](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/services/src/attestation/report_data.rs#L69-L90) requires `report_data[0:32]` to equal `SHA256(signing_address ‖ tls_fingerprint)` exactly, `cloud-api` and client verifiers must switch to the new preimage together).
- **Provider side (`GET /v1/attestation/report`):** Select one healthy, low-load replica using the gateway's placement engine, accepting an opaque `x-session-id` or `prompt_cache_key` affinity hint (so re-attestation after key rotation selects the same replica and preserves KV-cache locality) plus an exclusion parameter when a client rejects a replica.
- **Provider side (`cloud-api` routing):** Route inference requests by `X-Model-Pub-Key` to the matching replica and reject keys unknown to discovery. In NEAR's `cloud-api`, the routing, affinity, and strict v4 pinning components already exist: `X-Model-Pub-Key` validation ([crates/api/src/routes/common.rs:676-692](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/api/src/routes/common.rs#L676-L692)), key-pinned backend selection ([crates/inference_providers/src/attested/nearai/mod.rs:1480-1484](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L1480-L1484), [mod.rs:2618-2647](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L2618-L2647)), `x-session-id` / `prompt_cache_key` placement affinity ([crates/placement/src/decision.rs:75-85](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/placement/src/decision.rs#L75-L85)), and strict v4 model-key pinning (`ensure_strict_v4_pin` at [fleet.rs:869-920](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L869-L920), which rejects unknown or rotated keys with HTTP 421 `NoPubKeyProvider` on rotation-enabled fleets and returns HTTP 503 during cold discovery across chat and non-chat endpoints `/v1/images/generations`, `/v1/score`, `/v1/rerank`, and `/v1/embeddings` via `send_non_chat_pinned` at [mod.rs:1244-1257](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L1244-L1257), mapped at [mod.rs:219](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L219)). On E2EE v1–v3, `KeyGroup::UnknownKey` still routes unrestricted ([fleet.rs:133-150](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L133-L150), [fleet.rs:1522-1549](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L1522-L1549); see [NEAR Routing and Attestation](../providers/near/near_attestation.md#nearcloud-model-routing)), and non-rotation single-endpoint deployments bypass `ensure_strict_v4_pin` ([fleet.rs:873-875](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L873-L875)), so Path A requires unique per-replica ephemeral keys (plus rejecting unknown keys on v3 if v3 is retained).
- **Verifier side:** Verify the selected instance's TDX/GPU quote, `report_data` binding, and workload identity (`compose_hash` and the `compose-manager` controls in [near_compose_manager.md](near_compose_manager.md), confirming that only `inference-proxy` can call `GetQuote` to bind the key), keeping single-instance verification cost even on large fleets; no external KMS, authorization contract, or sibling model under a shared `app_id` can derive or export the instance's decryption key.
- **Replica restarts, key rotation, and optional overflow:** If a selected replica goes down, reboots, or rotates its ephemeral E2EE key, the gateway returns an explicit pre-inference stale-key rejection — NEAR's HTTP 421 `NoPubKeyProvider` contract is already active on `attested/nearai` for E2EE v4 across chat and non-chat endpoints (needing extension only if v3 or non-rotation single-endpoint deployments are included). The client then re-attests, obtains a fresh ephemeral key, and re-issues the request without needing multi-recipient wrapping. If the gateway also wants per-request overflow across busy replicas without a client retry, `/v1/attestation/report` can instead return a small cohort (for example, 2–4 replicas) and clients can wrap each request's symmetric content key separately for every approved replica in that cohort (~80 bytes per replica), allowing rerouting only among client-verified machines.
- **Residual risk:** Requires client re-attestation on replica drain unless paired with wrapping each request key for a small cohort of replicas; `dstack-kms` still governs any remaining KMS-backed signing or TLS keys (covered by Baseline 1 and Baseline 2 above).

#### Path B: Keep Shared KMS E2EE Keys (Constrain `dstack-kms` in the TCB)

Keeping shared KMS-derived keys while closing key-custody gaps requires five combined measures:

- **One model per CVM with its own `app_id`:** Run one model per CVM with its own distinct `app_id` and authorization policy rather than co-locating multiple models in one CVM (such as `prod/pack-small-models.yaml`) or sharing one `app_id` across models, so a compromised CVM for one model cannot call `get_key` to derive another model's E2EE, OHTTP, or signing keys. (Because `app_id` is per CVM, models sharing a CVM cannot have separate `app_id`s, and while `compose-manager` selects workloads at run time, `app_id` alone does not name the model.)

- **Public on-chain policy:** Back `AuthApi::Webhook` with public on-chain `DstackKms` and `DstackApp` contracts rather than a private off-chain database, enable `disableUpgrades`, disable `allowAnyDevice`, and put any remaining governance upgrades behind a public timelock. Because `chain_id` and `kms_contract_address` in `GetMeta` are unsigned, verifiers must pin `(chain_id, kms_contract_address)` out of band (or verify them from the serving KMS CVM's measured `compose_hash`), confirm the contract's registered KMS root matches `ca_pubkey`/`k256_pubkey`, and query the model's RTMR3 `app_id` to verify every authorized `compose_hash` and `KmsImportKeys` KMS measurement.
- **Measurement-bound key derivation:** Mix verified boot measurements (`app_id`, `compose_hash`, and `os_image_hash`, plus GPU evidence once `BootInfo` and `dstack-kms` are extended to verify it — `BootInfo` carries no GPU evidence today) directly into the HKDF context in `dstack-kms` and sign them into the key custody certificate. Replicas then share a key only if they booted the exact same software stack, preventing a compromised `auth_api` from deriving an audited release's key for a modified `compose_hash`.
- **Short-lived one-way epoch seeds:** Derive model E2EE keys from an in-memory epoch seed inside `dstack-kms` (never derivable from the persistent `root-k256.key` on disk) that advances via a one-way KDF each epoch, refuse requests for expired epochs (`get_app_key` currently serves any epoch at or below the current one via `authorized_epoch`, [main_service.rs:378-397](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L378-L397)), stop exporting historical roots in `handover_keys`, and erase expired epoch keys from memory across all KMS nodes and inference replicas to bound forward-secrecy exposure to one short epoch window.
- **Key-release transparency log (with serving-KMS attestation):** Per-host facts (`instance_id`, GPU quotes, [`compose-manager` logs](near_compose_manager.md), and Proof of Cloud hardware IDs) vary by machine and cannot be mixed into a shared HKDF. To prevent unlisted key holders from remaining hidden, `dstack-kms` must log each key release's full attestation bundle to an independent append-only transparency log before releasing the key — and verifiers must attest the serving KMS replica's code so an unattested replica cannot release keys without logging them.
- **Residual risk:** Keeps `dstack-kms` and every active replica in the confidentiality TCB, requires fleet-wide memory erasure of expired keys for forward secrecy, and still does not let clients exclude a single failing replica from a shared key.

### Trade-Off Summary

**Baseline 1 + Baseline 2 + Path A** removes `dstack-kms` from TLS and E2EE while attesting the KMS for any remaining signing or disk keys. Path A still supports gateway load balancing during initial backend selection (`GET /v1/attestation/report`); if load balancing, replica drain, or key rotation requires moving a client to a different backend immediately, the gateway returns a pre-inference stale-key rejection and the client re-attests to obtain a new backend E2EE key and transparently re-issues the request. **Baseline 1 + Baseline 2 + Path B** is needed only if a deployment requires stateless per-request rerouting across all replicas under one shared key without a client re-attestation round-trip.

| Component | Closes | Residual Risk |
| --- | --- | --- |
| Baseline 1 (ephemeral TLS keys in CVM RAM; remove S3 backup) | TLS private-key exposure via `dstack-kms`/S3, unauthenticated archive tampering/rollback, and shared TLS SPKIs (KMS-CSR variant removes S3 export only) | Does not address KMS-backed E2EE or signing keys (KMS-CSR variant keeps KMS in TLS custody) |
| Baseline 2 (`GetMeta` + KMS root pinning) | Root-key origin for keys backed by `dstack-kms` | Does not attest the serving KMS replica, unaudited `auth_api` policy, and shared-key replicas |
| Path A (ephemeral per-instance E2EE keys + `GetQuote` isolation + workload check + `X-Model-Pub-Key` routing) | Gaps 1, 2, and 3 for E2EE confidentiality without `dstack-kms` in the E2EE TCB | Re-attestation on replica drain unless paired with small-cohort multi-recipient wrapping; KMS still governs remaining KMS-backed signing keys |
| Path B (one model per CVM + per-model `app_id` + on-chain policy + measurement-bound short-lived KMS keys + transparency log) | Gap 2, cross-model key derivation, and windowed forward secrecy while keeping single-key load balancing | High KMS and fleet-wide key-erasure complexity; `dstack-kms` remains in the E2EE TCB; no per-instance exclusion |

---

## References

Citations in this report pin `Dstack-TEE/dstack@f76d3436`, `nearai/cloud-api@ce159d28`, `nearai/inference-proxy@71ab6d13`, and `nearai/cvm-ingress@5654d298` for the KMS, key-derivation, and routing code inspected here (whereas [retry contracts](../transport/retries.md) pins `nearai/cloud-api@1c8057f3` for the HTTP 421 stale-key contract).

- **Dstack KMS source (`Dstack-TEE/dstack` @ `f76d3436`):**
  - [dstack-attest/src/attestation.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-attest/src/attestation.rs#L2680-L2685) — TDX debug-bit rejection (`validate_tcb`)
  - [kms/kms.toml](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/kms.toml#L72-L106) — keyring storage, self-authorization defaults (72–87), and opt-in non-TDX key-release switches including `nitro_enclave_key_release` (88–106)
  - [kms/src/config.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/config.rs#L250-L292) — `AuthApi` (`Dev` vs `Webhook`) and keyring paths
  - [kms/src/onboard_service.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/onboard_service.rs#L959-L968) — `EpochRoot::attest()` binding `ca_pubkey` and `k256_pubkey` ([lines 1399–1402](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/onboard_service.rs#L1399-L1402))
  - [kms/src/main_service.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service.rs#L378-L1158) — `authorized_epoch` (378–397), `derive_app_keys` (465–474), `handover_keys` (663–698), non-TDX key-release switches (786–799), `ensure_self_allowed` (802–830), `ensure_kms_allowed`, `ensure_attestation_policy`, `get_app_key`, `get_meta` (1130–1158)
  - [guest-agent/src/rpc_service.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/guest-agent/src/rpc_service.rs#L778-L805) — deterministic `get_key` derivation across replicas
  - [dstack-util/src/system_setup.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/dstack-util/src/system_setup.rs#L3238-L3268) — `measure_app_info` host-supplied `instance_id_seed` derivation
  - [kms/src/main_service/upgrade_authority.rs](https://github.com/Dstack-TEE/dstack/blob/f76d3436df76fe3613ba2b13ea1a187712e619f6/dstack/kms/src/main_service/upgrade_authority.rs#L409-L434) — `AuthApi::Dev` and `AuthApi::Webhook` authorization dispatch
- **NEAR AI `cloud-api` source (`nearai/cloud-api` @ `ce159d28`):**
  - [crates/services/src/attestation/keys.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/services/src/attestation/keys.rs#L12-L13) — gateway signing key paths derived from `dstack-kms`
  - [crates/inference_providers/src/spki_verifier.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/spki_verifier.rs#L162-L169) — `SpkiFingerprintVerifier::verify_server_cert` WebPKI check before SPKI pinning
  - [crates/services/src/attestation/report_data.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/services/src/attestation/report_data.rs#L69-L127) — `check_fingerprint_binding` (69–90) and `StrictBoundReportDataVerifier` (108–127) (`SHA256(signing_address ‖ tls_cert_fingerprint)`)
  - [crates/api/src/routes/responses.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/api/src/routes/responses.rs#L120-L142) — typed `/v1/responses` E2EE v3/v4 rejection
  - [crates/api/src/routes/common.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/api/src/routes/common.rs#L556-L692) — `X-Encryption-Version` (556–587) and `X-Model-Pub-Key` (676–692) header validation
  - [crates/inference_providers/src/attested/nearai/mod.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L1244-L1484) — `send_non_chat_pinned` (1244–1257, HTTP 421 mapping at [line 219](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L219)), `pinned_pub_key` extraction (1480–1484), and key-pinned chat placement ([lines 2618–2647](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L2618-L2647), [lines 2899–2913](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/mod.rs#L2899-L2913))
  - [crates/inference_providers/src/attested/nearai/fleet.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L133-L150) — `KeyGroup`, `fallback_indices_for_with_policy` ([lines 791–847](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L791-L847)), `ensure_strict_v4_pin` ([lines 869–920](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L869-L920)), and `resolve_key_group` ([lines 1522–1549](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/inference_providers/src/attested/nearai/fleet.rs#L1522-L1549))
  - [crates/placement/src/decision.rs](https://github.com/nearai/cloud-api/blob/ce159d28c9d70f27d4ead6f5ac6a53be26e74905/crates/placement/src/decision.rs#L75-L85) — `x-session-id` and `prompt_cache_key` placement affinity sources
- **NEAR AI `cvm-ingress` source (`nearai/cvm-ingress` @ `5654d298`):**
  - [entrypoint.sh](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/entrypoint.sh#L19-L86) — `dstack-kms` derivation of `/ingress/cert-encryption` (19–33) and multi-instance certificate wait loop (60–86)
  - [lib/crypto.sh](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/crypto.sh#L4-L18) — unauthenticated AES-256-CBC encryption of certificate archives
  - [lib/certs.sh](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/certs.sh#L4-L112) — shared archive name (`certs.tar.enc`, line 4), unauthenticated decrypt + `tar xf` (35–43), encrypted S3 upload (50–83), and `certbot` key generation (85–112)
  - [lib/s3.sh](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/s3.sh#L4-L16) — `aws s3 cp` upload and download of `s3://${S3_BUCKET}/${S3_PREFIX}/${s3_key}`
  - [lib/validate.sh](https://github.com/nearai/cvm-ingress/blob/5654d298a2d1f8a9e7f42325ac7dfbe8c8824bc9/lib/validate.sh#L21) — default `S3_PREFIX=cvm-ingress`
- **NEAR AI inference-proxy source (`nearai/inference-proxy` @ `71ab6d13`):**
  - [src/signing.rs](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/signing.rs#L149-L182) — KMS key derivation by `model_name`
  - [src/encryption.rs](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption.rs#L778-L787) — E2EE v1–v3 reuse of signing keys
  - [src/encryption_v4.rs](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/encryption_v4.rs#L635-L640) — E2EE v4 reuse of signing keys
  - [src/ohttp_gateway.rs](https://github.com/nearai/inference-proxy/blob/71ab6d13564af960efd860eee5af53e2d7fb8e3f/src/ohttp_gateway.rs#L9-L33) — OHTTP HPKE derivation from Ed25519 signing seed
- **Security advisories and checked-in captures:**
  - [NEAR AI Security Incident Report: SGLang Vulnerability](https://near.ai/blog/security-incident-report-sglang-vulnerability) (published 9 November 2026; updated 25 November 2026; fetched 2026-12-05)
  - Checked-in NEAR captures: `neardirect_z-ai_glm-5.3-flash_20260909_201111` and `nearcloud_z-ai_glm-5.3-flash_20260910_153519` at [`5573a79c`](https://github.com/13rac1/teep/commit/5573a79c), `current/neardirect_near` and `current/nearcloud_gateway` at [`9200d3d8`](https://github.com/13rac1/teep/commit/9200d3d8) (2026-11-13), and [`internal/attestation/testdata/near_compose_manager.json`](../../internal/attestation/testdata/near_compose_manager.json) (2026-11-21)
- **Related documents:**
  - [NEAR Cloud Gateway Integrity: Direct Retirement, Gateway Plaintext, and Partial Backend Admission](near_gateway_integrity.md)
  - [Dstack Integrity Chain: In-Band Discovery Gap](dstack_integrity.md)
  - [NEAR Compose-Manager: Unverified In-CVM Builds and Runtime Deployment Gaps](near_compose_manager.md)
  - [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](aci_gateway.md)
  - [ACI/1 Specification: Assurance Limits and Deployment Requirements](aci_specification.md)
  - [NEAR Routing and Attestation](../providers/near/near_attestation.md)

---

## ACI X25519 custody

The [gateway](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/src/dstack.rs#L192-L208)
derives an X25519 public key and a compressed secp256k1 public key from
the same 32 bytes. The [guest agent](https://github.com/Dstack-TEE/dstack/blob/cff41d01d247e0815e1bb81d591cd942e1150d78/dstack/guest-agent/src/rpc_service.rs#L778-L828)
signs the purpose and the hexadecimal secp256k1 public key. The signature
does not cover the X25519 public key. The guest agent can also quote
report data supplied by its caller.

[teep](../../internal/provider/aci/keyset.go) verifies the secp256k1
custody chain for `aci.e2ee.v1` against the accepted root and application.
The canonical ACI statement binds the keyset digest to the client nonce
in the gateway quote. The Venice and NanoGPT compatibility reports bind
only the signing key and nonce. Neither the canonical quote nor a matching
copy of the X25519 key in a custody record proves KMS derivation.
The [keyset binding factor](aci_gateway.md#aci-encryption-suites) describes
what the gateway signed. A canonical keyset can pass that check while
`aci_x25519_derivation` fails.

Pinning a key from the same response could detect a later change but
cannot authenticate the initial key. Independent operator approval
could restrict the set of acceptable keys. Approval alone cannot prove
that the KMS derived a key or that only the gateway holds its secret.

The [X25519 role](https://github.com/Dstack-TEE/private-ai-gateway/blob/2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6/src/dstack.rs#L192-L208)
uses a separate purpose, `aci.e2ee.x25519.v1`. For canonical v2.1, teep also verifies
the signature chain for this purpose and its secp256k1 counterpart.
The `aci_x25519_derivation` factor records the remaining failure.
Phala Cloud allows this failure by default.
A workload that controls the quoted keyset could name an X25519 key
whose private key another party holds. That party could decrypt traffic
encrypted to the key if it obtained the ciphertext. A successful exchange
does not establish exclusive custody.

Closing this gap requires independently trusted evidence linking the
exact X25519 public key to the verified application, purpose and KMS
chain. This is separate from verifying which application received a key
and which software the KMS permits to obtain it.
See [the ACI deployments](aci_gateway.md#aci-encryption-suites).

## Teep Status

- **Venice / Phala / NanoGPT (ACI/1):** `aci_key_custody` verifies the secp256k1 dstack-KMS signature chain against compiled-in pairs of KMS root and gateway app ID captured from earlier live attestations (the 2026-11-12 pair and the dstack-0.6.7 pairs were compared by hand with Phala's on-chain contracts in [keyset.go](../../internal/provider/aci/keyset.go)), but does not verify the `dstack-kms` CVM's own bootstrap quote or on-chain `DstackKms`/`DstackApp` contract state at runtime (see [aci_gateway.md](aci_gateway.md#verifier-policy-and-enforcement-gaps)).
- **NEAR (`neardirect` and `nearcloud`):** `teep` parses `key_provider_info` ([info.go](../../internal/provider/nearparse/info.go)) and replays RTMR3 (`event_log_integrity`), but does not pin NEAR's KMS CA public key, verify NEAR's `dstack-kms` CVM quote, or query any `DstackKms`/`DstackApp` policy.
- **Planned enforcement:** Once providers publish `dstack-kms` `GetMeta` evidence and on-chain `DstackKms`/`DstackApp` identifiers, `teep` can add KMS-quote verification, RTMR3 `key-provider` pinning, and on-chain authorized-`compose_hash` checks. For Path A (ephemeral per-instance E2EE keys), `teep` already implements pre-inference key-rejection recovery (re-attesting and retrying once for E2EE requests) on NearCloud (HTTP 421 stale-key and HTTP 400 decryption-failure responses), NearDirect, Tinfoil, and Phala Cloud ([retry contracts](../transport/retries.md)). It also implements instance-failover retries on Chutes, so replica restarts and ephemeral key rotations work without multi-recipient wrapping.
