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
# "venice:e2ee-glm-5-3-flash"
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
    model="venice:e2ee-glm-5-3-flash",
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
teep verify venice --model e2ee-glm-5-3-flash
```

Teep checks up to 62 factors across four tiers covering hardware, encryption, supply chain, and gateway attestation (61 configurable factors plus the non-waivable `evidence_verified` check reported when fetched attestation evidence has no verifier), then prints which pass, fail, or skip. Factors that skip are optional policy checks not configured for your setup. Factors that fail are known current limitations — see [attestation gaps](docs/attestation_gaps/) for details. A published result can also carry the label ["Not yet handled by TEE Proof"](README_ADVANCED.md#published-results-not-yet-handled-by-tee-proof).

Exits with code 1 if any enforced factor fails. Run `teep help factors` for the complete factor reference, or see [Verification Factors](#verification-factors).

## FAQ

**Does this slow down my app?**
The first request for a model fetches and verifies attestation. After that, teep reuses the verified authorization across requests: providers with attested TLS key binding (NEAR, Phala Cloud, and Tinfoil Cloud) reuse the authorization while its attested identity and required encryption keys remain valid, and other providers (Venice, Chutes, and NanoGPT) cache authorizations for 1 hour. Any key, TLS identity, or decryption failure invalidates the cached authorization immediately. See [authorization reuse and approval withdrawal](docs/transport/README.md#routes-and-authorizations).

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
| [NanoGPT](https://nano-gpt.com) | TEE attestation (Intel TDX and NVIDIA GPU); plaintext over TLS by default (`e2ee = true` encrypts ACI/1 models to the gateway) |
| [Chutes](https://chutes.ai) | End-to-end encryption (ML-KEM-768 + ChaCha20-Poly1305) with multi-instance failover |
| [Phala Cloud](https://phala.network) | End-to-end encryption (ECDH + AES-256-GCM) to the attested private-ai-gateway |
| [Tinfoil](https://tinfoil.sh) (Cloud) | End-to-end encryption (HPKE X25519 + AES-256-GCM) via Tinfoil's model router |
| [Tinfoil](https://tinfoil.sh) (Direct) | Disabled (enclave hosts do not answer attestation requests; use Tinfoil Cloud) |

See [README_ADVANCED.md](README_ADVANCED.md) for cryptographic details.

## Verification Factors

Teep organizes its 62 verification factors into four tiers:

| Tier | Factors | What it verifies |
|------|---------|------------------|
| **Tier 1: Core Attestation** | 11 | Response schema, client nonce echo, hardware quote (Intel TDX QuoteV4 or QuoteV5, or AMD SEV-SNP), certificate chain, signature, debug-disabled state, enclave public key, and boot and measurement allowlists |
| **Tier 2: Binding & Crypto** | 19 | Hardware `REPORTDATA` key binding, Intel PCS and SEV-SNP TCB status, NVIDIA GPU signatures and NRAS verification, E2EE capability and round-trip encryption, and ACI/1 keyset custody, attested sessions, and receipts |
| **Tier 3: Supply Chain & Channel Integrity** | 16 | Attested TLS key binding, CPU/GPU binding, NVSwitch binding, model weight measurement, container compose binding, Rekor/Sigstore provenance, Proof of Cloud CPU registry, TDX event-log replay, and compose-manager action logs |
| **Tier 4: Gateway Attestation** | 15 and `evidence_verified` | Independent TEE verification of gateway enclaves (`nearcloud`, `tinfoil_v3_cloud`, and ACI/1 gateways for Venice, Phala Cloud, and NanoGPT), plus the non-waivable [`evidence_verified`](README_ADVANCED.md#unverified-evidence) check when required evidence has no verifier |

Run `teep help factors` for the complete canonical description of all 62 factors, `teep help tiers` for the one-line summary list, or `teep help <factor>` for any single factor. See [README_ADVANCED.md](README_ADVANCED.md#verification-factor-reference) for architectural details and supply-chain policy semantics.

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
