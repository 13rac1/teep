<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/teep-logo.svg">
  <img alt="TEE Proof" src="docs/brand/teep-logo-light.svg" width="162">
</picture>

# TEE Proof

[![CI](https://github.com/13rac1/teep/actions/workflows/ci.yml/badge.svg)](https://github.com/13rac1/teep/actions/workflows/ci.yml)
[![Coverage](https://raw.githubusercontent.com/13rac1/teep/badges/coverage.svg)](https://github.com/13rac1/teep/actions/workflows/ci.yml)
[![License: AGPL](https://img.shields.io/badge/License-AGPL-green.svg)](https://opensource.org/license/agpl-3-0)

**Verify that AI providers can't read your prompts — even if they wanted to.**

When you type a prompt into an AI API, the company can read everything — your questions, your code, your medical questions, your unreleased ideas. TEE Proof changes that. It's a local proxy that sits between your app and the AI provider, verifies the model is running in a secure hardware vault, and encrypts your conversation so only that hardware can read it — not the company, not their employees, not an attacker who's compromised their servers. `teep` is the short form of TEE Proof and the name of its command.

```
Client (any OpenAI SDK) ──► localhost:8337 (teep)
                                │
                                ├── Prove the server is genuine hardware
                                ├── Encrypt so only that hardware can read it
                                └── Return plaintext to your app
```

## Works With

Teep works with any OpenAI-compatible app. Change the base URL to `http://127.0.0.1:8337/v1` in your app's settings:

[OpenClaw](https://openclaw.ai/) · [IronClaw](https://www.ironclaw.com/)

[Open WebUI](https://openwebui.com) · [AnythingLLM](https://anythinglm.com) · [LibreChat](https://librechat.ai)

[Aider](https://aider.chat) · [Cline](https://cline.bot) · [Opencode](https://opencode.ai)

## Supported Providers

[Venice AI](https://venice.ai) · [NEAR AI](https://near.ai) · [Chutes](https://chutes.ai) · [Tinfoil](https://tinfoil.sh) · [Phala Cloud](https://phala.network) · [NanoGPT](https://nano-gpt.com)

## Quick Start

Binary releases coming soon. For now, requires Go 1.26+.

```bash
# Install
go install github.com/13rac1/teep/cmd/teep@latest

# Set API keys for whichever providers you want to use
export VENICE_API_KEY="your-key-here"
export NEARAI_API_KEY="your-key-here"
export CHUTES_API_KEY="your-key-here"
export TINFOIL_API_KEY="your-key-here"

# Start the proxy — all providers with a configured key are active simultaneously
teep serve
```

Query `/v1/models` to see all available `provider:model` combinations:

```bash
curl http://127.0.0.1:8337/v1/models | jq '.data[].id'
# "venice:e2ee-qwen3-5-122b-a10b"
# "neardirect:Qwen/Qwen3-VL-30B-A3B-Instruct"
# "chutes:deepseek-ai/DeepSeek-V3-0324-TEE"
# "tinfoil_v3_cloud:llama3-3-70b"
# ...
```

Point any OpenAI-compatible client at `http://127.0.0.1:8337` and use the `provider:model` format:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8337/v1", api_key="unused")
resp = client.chat.completions.create(
    model="venice:e2ee-qwen3-5-122b-a10b",
    # model="neardirect:Qwen/Qwen3-VL-30B-A3B-Instruct",
    # model="chutes:deepseek-ai/DeepSeek-V3-0324-TEE",
    # model="tinfoil_v3_cloud:llama3-3-70b",
    messages=[{"role": "user", "content": "Hello from a TEE"}],
)
print(resp.choices[0].message.content)
```

## How It Works

Before forwarding your request, teep asks three questions:

1. **Is the hardware real?** — The server proves it's running on genuine Intel TDX or AMD SEV-SNP hardware. A fake server can't forge this proof.

2. **Is the encryption real?** — The encryption key was generated inside the verified hardware. The provider cannot intercept it.

3. **Is the software trustworthy?** — Container images and deployment configuration are verified against public transparency logs that can't be altered.

If any enforced check fails, teep blocks the request. Run `teep verify` to see the full report.

## Attestation Verification

Run a standalone check against any configured provider:

```bash
teep verify venice --model e2ee-qwen3-5-122b-a10b
```

Teep checks up to 59 factors across hardware, encryption, and supply chain (58 configurable factors listed below plus the non-waivable `evidence_verified` check reported when fetched attestation evidence has no verifier), then prints which pass, fail, or skip. Factors that skip are typically optional policy checks not configured for your setup. Factors that fail are known current limitations — see [attestation gaps](docs/attestation_gaps/) for details. A published result can also have the label ["Not yet handled by TEE Proof"](README_ADVANCED.md#published-results-not-yet-handled-by-tee-proof).

Exits with code 1 if any enforced factor fails. For the full factor list, see [Verification Factors](#verification-factors).

## FAQ

**Does this slow down my app?**
The first request for an uncached authorization fetches and fully verifies attestation. NEAR and Tinfoil TLS-binding providers reuse that authorization while its attested identity and required encryption keys remain usable, until explicit invalidation, eviction, or process exit. Evidence expiration alone does not trigger renewal. Other providers retain their existing cache policies. See [authorization reuse and approval withdrawal](docs/transport/README.md#routes-and-authorizations).

**What does this actually protect against?**
Teep protects your prompts from the AI company's employees, a compromised data center, and a network attacker who can see your traffic. It does not protect against a malicious model or hardware backdoors. See [Verification Factors](#verification-factors) for exactly what each provider currently proves.

**What if verification fails?**
Teep blocks the request and returns an error. It never forwards a request to an unverified provider. Run `teep verify` to see exactly which checks failed and why.

**Do I need to trust teep?**
Teep runs entirely on your machine. Your prompts never pass through a teep server. You can verify the binary's own build provenance with `teep self-check`.

**Is this free?**
Yes. Teep is open source under AGPL-3.0. Dual licensing is available for commercial use.

## Provider Details

| Provider | What teep does |
|----------|---------------|
| [Venice AI](https://venice.ai) | End-to-end encryption (ECDH + AES-256-GCM) |
| [NEAR AI Direct](https://near.ai) | Attested HTTP/2 pools to model-specific TEE nodes |
| [NEAR AI Cloud](https://near.ai) | Attested HTTP/2 pools through a TEE-attested gateway |
| [NanoGPT](https://nano-gpt.com) | TEE attestation with Intel TDX + NVIDIA GPU; no end-to-end encryption by default (plaintext over TLS to NanoGPT); `e2ee = true` encrypts to the attested gateway for ACI/1 models, which NanoGPT did not forward on 2026-10-30 |
| [Chutes](https://chutes.ai) | End-to-end encryption (ML-KEM-768 + ChaCha20-Poly1305) with multi-instance failover |
| [Phala Cloud](https://phala.network) | End-to-end encryption (ECDH + AES-256-GCM) to the attested private-ai-gateway |
| [Tinfoil](https://tinfoil.sh) (Cloud) | End-to-end encryption (HPKE X25519 + AES-256-GCM) via Tinfoil's model router |
| [Tinfoil](https://tinfoil.sh) (Direct) | Disabled: Tinfoil's enclave hosts do not answer attestation requests (observed 2026-11-12). Use Tinfoil (Cloud). |

See [README_ADVANCED.md](README_ADVANCED.md) for cryptographic details.

## Verification Factors

### Tier 1: Core Attestation

Is the hardware genuine? These checks verify the TDX quote (or SEV-SNP report) is present, properly signed, and not from a debug enclave.

<details>
<summary>11 factors</summary>

| # | Factor | Description |
|---|--------|-------------|
| 1 | `nonce_match` | Attestation response nonce matches submitted nonce; a gateway-variant ACI/1 response echoes no nonce, so it fails, and freshness rests on `gateway_tee_reportdata_binding`; the Chutes evidence response echoes no nonce either, so it fails, and freshness rests on `tee_reportdata_binding`; a nonce that only an unverified body states fails |
| 2 | `tee_quote_present` | Attestation includes a hardware quote (Intel TDX or AMD SEV-SNP) |
| 3 | `tee_quote_structure` | Hardware quote parses as valid QuoteV4 or SEV-SNP report |
| 4 | `tee_cert_chain` | Certificate chain verifies against Intel or AMD root CA |
| 5 | `tee_quote_signature` | Quote signature valid under attestation key |
| 6 | `tee_debug_disabled` | TD_ATTRIBUTES debug bit is 0 (production enclave) |
| 7 | `tee_measurement` | MRTD and MRSEAM match configured measurement policy allowlists |
| 8 | `tee_hardware_config` | RTMR[0] matches hardware config allowlist |
| 9 | `tee_boot_config` | RTMR[1] and RTMR[2] match boot config allowlists; not applicable to SEV-SNP, whose launch measurement (`tee_measurement`) covers the boot |
| 10 | `signing_key_present` | Enclave ECDH public key present (API field: `signing_key`) |
| 11 | `response_schema` | Attestation response JSON matches expected schema (no unknown or missing fields) |

On AMD SEV-SNP, a failed certificate retrieval and a rejected certificate or report fail the same factors with different details. [AMD certificate retrieval](docs/providers/tinfoil/tinfoil_support.md#amd-certificate-retrieval) describes the two classes.

</details>

### Tier 2: Binding & Crypto

Is the encryption bound to the hardware? These checks verify the encryption key can't be swapped out, GPU attestation is valid, and E2EE key exchange is possible.

<details>
<summary>16 factors</summary>

| # | Factor | Description |
|---|--------|-------------|
| 12 | `tee_reportdata_binding` | REPORTDATA cryptographically binds enclave public key to TDX quote (vendor-specific scheme) |
| 13 | `intel_pcs_collateral` | Intel PCS collateral fetched for TCB status |
| 14 | `tee_tcb_current` | For TDX, only `UpToDate` passes; `SWHardeningNeeded`, online collateral errors, and missing or unrecognized statuses fail closed (`--offline` skips). SEV-SNP requires minimum firmware and microcode versions. |
| 15 | `tee_tcb_not_revoked` | For TDX, requires verified Intel PCS collateral (including PCK CRL) and a recognized non-`Revoked` status; online collateral errors and missing or unrecognized statuses fail closed (`--offline` skips). SEV-SNP repeats the minimum version check without checking the AMD revocation list. |
| 16 | `nvidia_payload_present` | NVIDIA payload or GPU evidence present; nothing is verified here |
| 17 | `nvidia_signature` | Each GPU's certificate chain verifies to the pinned NVIDIA root and its SPDM ECDSA P-384 signature covers the expected requester nonce |
| 18 | `nvidia_claims` | NVIDIA EAT: the top-level nonce matches the client nonce and the evidence verified; fails otherwise; not applicable to direct SPDM evidence, which carries no claims. Architecture, GPU count, driver version and confidential computing mode are not checked |
| 19 | `nvidia_nonce_client_bound` | Nonce in NVIDIA EAT payload matches submitted nonce |
| 20 | `nvidia_nras_verified` | NVIDIA NRAS RIM measurement comparison passed |
| 21 | `e2ee_capable` | Provider returned enough info for E2EE key exchange |
| 22 | `e2ee_usable` | E2EE round-trip succeeded with the verified enclave key |
| 23 | `aci_key_custody` | ACI/1: workload keyset digest recomputed, signing key is a keyset E2EE key, the dstack-KMS custody chain verifies to an accepted KMS root, and the keyset expires within 365 days |
| 24 | `aci_backend_named` | ACI/1: attested evidence binds a backend for the requested model; no ACI/1 evidence does today, so it fails, allowed by default, and names any provider-asserted model and upstream model |
| 25 | `aci_session_verified` | Phala Cloud ACI/1: at least one attested session of the model passed the audit of its evidence (quote, MRTD/MRSEAM, REPORTDATA with the session nonce, channel binding, GPU evidence except for a NEAR AI gateway session, and for the Phala model CVM and the NEAR AI gateway compose binding and event-log replay); each request pins the verified sessions |
| 26 | `aci_session_host_attested` | Phala Cloud ACI/1: the evidence of every pinned session covers the model host. Fails when a pinned session has the evidence of a gateway, such as the NEAR AI gateway, which forwards the request to a model host that no evidence covers; allowed by default for Phala Cloud. |
| 27 | `aci_receipt_verified` | Phala Cloud ACI/1: `teep verify` checks the signed receipt of its probe response (signature, keyset, request and response hashes, pinned session); fails on any failure to obtain a verified receipt after a verified probe stream; skipped without a receipt to check (in `teep serve`, which checks every response, when the report blocks requests, without an API key, or with `--offline`) |

</details>

### Tier 3: Supply Chain & Channel Integrity

Is the software what it claims to be? These checks verify container provenance, deployment manifests, TLS binding, and runtime integrity.

<details>
<summary>16 factors</summary>

| # | Factor | Description |
|---|--------|-------------|
| 28 | `tls_key_binding` | TLS certificate key matches attestation document |
| 29 | `cpu_gpu_chain` | CPU attestation cryptographically binds GPU attestation |
| 30 | `nvswitch_binding` | NVSwitch fabric evidence hash verified in REPORTDATA (multi-GPU NVLink nodes) |
| 31 | `measured_model_weights` | Attestation proves specific model weights by hash |
| 32 | `build_transparency_log` | Checks build evidence against provider policy. See the [publisher verification limits](docs/providers/near/near_attestation.md#teep-publisher-verification-defect). |
| 33 | `component_recognition` | Attested supply-chain components are known for this provider and role |
| 34 | `provider_signer_recognition` | The signer identity matches provider policy. For compose images, the certificate chain can remain unverified. |
| 35 | `component_signature_recognition` | Signer evidence matches component policy. Some policies permit missing signatures. |
| 36 | `cpu_id_registry` | CPU ID verified against a known-good hardware registry |
| 37 | `compose_binding` | `sha256(app_compose)` matches TDX MRConfigID, binding docker-compose manifest to hardware attestation |
| 38 | `sigstore_verification` | Checks log coverage of image digests under provider policy. Presence alone cannot authenticate the publisher. |
| 39 | `sigstore_code_verified` | Sigstore DSSE bundle code measurements match live enclave (Tinfoil-specific) |
| 40 | `event_log_integrity` | Event log replayed against TDX RTMRs — proves log is authentic and complete |
| 41 | `compose_manager_quote` | NEAR: the compose-manager quote is genuine, has the measurements of the verified instance quote, and its REPORTDATA binds sha256(action log) and the client nonce |
| 42 | `compose_manager_tcb` | NEAR: the compose-manager quote TCB is UpToDate per Intel PCS |
| 43 | `compose_manager_actions` | NEAR: every compose file the action log stages or brings up is served by GitHub at its commit under nearai/cvm-compose-files with its bytes (a fork's commit included) and pins every service image by digest, and every compose-manager it starts is nearaidev/compose-manager pinned by digest; commands, volumes and privileges are not checked |

</details>

### Tier 4: Gateway Attestation

Available only for providers that route traffic through an independently-attested
TEE gateway: `nearcloud` (Intel TDX), `tinfoil_v3_cloud` (AMD SEV-SNP), and
the ACI/1 models of Venice, Phala Cloud and NanoGPT (Intel TDX, one shared
gateway). These factors verify the gateway itself. For tinfoil_v3_cloud and
ACI/1 this tier carries the only CPU attestation there is — the machine
serving inference exposes none, and the core tee_* factors state that. See
[ACI/1 Gateway](docs/attestation_gaps/aci_gateway.md).

<details>
<summary>15 factors</summary>

| # | Factor | Description |
|---|--------|-------------|
| 44 | `gateway_nonce_match` | Gateway request nonce matches the client nonce; a gateway-variant ACI/1 response echoes no nonce, so it fails, and freshness rests on `gateway_tee_reportdata_binding` |
| 45 | `gateway_tee_quote_present` | Gateway quote or report is present |
| 46 | `gateway_tee_quote_structure` | Gateway quote parses as valid QuoteV4 or SEV-SNP report |
| 47 | `gateway_tee_cert_chain` | Gateway cert chain verifies against Intel or AMD root CA |
| 48 | `gateway_tee_quote_signature` | Gateway quote signature valid |
| 49 | `gateway_tee_debug_disabled` | Gateway debug bit is 0 (TDX TD_ATTRIBUTES or SEV-SNP guest policy) |
| 50 | `gateway_tee_measurement` | Gateway measurements match the gateway policy allowlists |
| 51 | `gateway_tee_hardware_config` | Gateway RTMR[0] matches hardware config allowlist; for an SEV-SNP gateway, the guest policy forbids debug, the migration agent and single-socket mode, allows SMT, and the firmware build and version meet the minimums |
| 52 | `gateway_tee_boot_config` | Gateway RTMR[1] and RTMR[2] match boot config allowlists; not applicable to an SEV-SNP gateway, whose launch measurement (`gateway_tee_measurement`) covers the boot |
| 53 | `gateway_tee_reportdata_binding` | Gateway REPORTDATA binding verified |
| 54 | `gateway_compose_binding` | Gateway TDX MRConfigID binds sha256(app_compose) (version 1 holds it, version 3 holds the dstack launch document that contains it), and the hash is in `gateway_compose_hash_allow` when that list is set; with `gateway_compose_template_allow`, `gateway_launcher_digest_allow` and `gateway_min_commit` set, the compose also passes the [template rule](docs/measurement_allowlists.md#gateway-policy); not applicable to an SEV-SNP gateway, unless a compose policy is set, which fails |
| 55 | `gateway_cpu_id_registry` | Gateway CPU PPID verified in Proof of Cloud registry; not applicable to an SEV-SNP gateway |
| 56 | `gateway_event_log_integrity` | Gateway event log replayed; all 4 RTMRs match quote; not applicable to an SEV-SNP gateway, which exposes no event log |
| 57 | `gateway_tee_tcb_current` | TDX requires `UpToDate` from Intel PCS. SEV-SNP requires minimum bootloader, TEE, SNP firmware and microcode versions. |
| 58 | `gateway_tee_tcb_not_revoked` | TDX requires verified Intel PCS collateral, including the PCK revocation list, and a known status other than `Revoked`. Offline mode skips both TDX checks. SEV-SNP repeats the minimum version check without checking the AMD revocation list. |

</details>

These tables list the 58 configurable factors; `teep help factors` lists 59, including the non-waivable `evidence_verified` check (reported when fetched attestation evidence has no verifier; it cannot be placed in `allow_fail`). For full factor descriptions, run `teep help factors` or see [README_ADVANCED.md](README_ADVANCED.md).

## Configuration

### Environment Variables

| Variable | Description |
|----------|-------------|
| `VENICE_API_KEY` | Venice AI API key |
| `NEARAI_API_KEY` | NEAR AI API key |
| `NANOGPT_API_KEY` | NanoGPT API key |
| `CHUTES_API_KEY` | Chutes API key |
| `PHALA_API_KEY` | Phala Cloud API key |
| `TINFOIL_API_KEY` | Tinfoil API key |
| `TEEP_LISTEN_ADDR` | Listen address (default `127.0.0.1:8337`) |
| `TEEP_API_KEY` | Optional local API key required on inference endpoints (`Authorization: Bearer <key>`); overrides TOML `api_key` / `api_key_env` |
| `TEEP_ALLOWED_HOSTS` | Optional comma-separated `Host` header allowlist enforced on all routes (e.g. `localhost:8337,teep.internal`); overrides TOML `allowed_hosts` |
| `TEEP_CONFIG` | Path to optional TOML config file |

For TOML configuration, enforcement policies, and measurement allowlists, see
[README_ADVANCED.md](README_ADVANCED.md#toml-configuration). For supported
endpoints and E2EE coverage, see [docs/api_support.md](docs/api_support.md).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) for commit rules, pull request
templates, and Contributor License Agreement instructions, and
[docs/testing.md](docs/testing.md) for repository-wide testing rules.

```bash
make help      # show available targets
make build     # build the teep binary
make test      # run tests with race detector
make test-live # run live network tests (requires internet)
make lint      # run repository lint checks (see CONTRIBUTING.md)
make check     # lint + test
```

## License

AGPL-3.0. See [LICENSE](LICENSE).

Dual licensing available.
