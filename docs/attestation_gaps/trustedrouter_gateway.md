# TrustedRouter Gateway: Attested Confidential Space Gateway, Unattested Inference Host

TrustedRouter attests its own API gateway inside Google Cloud Confidential Space,
but supplies no attestation evidence for the downstream model providers that execute
inference. Every prompt terminates TLS inside the verified gateway and then travels
over HTTPS to an unattested downstream model host without client-to-model end-to-end
encryption. Clients can verify the exact container image and TLS certificate of the
TrustedRouter gateway, but must still trust both Google's attestation signing service
and the downstream model provider not to inspect prompts.

## The Problem

The attackers in scope are a downstream model provider, a compromised release-hosting
account, or a compromised cloud attestation signing service. A downstream model
provider receives every prompt and response in plaintext because it sits outside the
attested gateway, and a compromised release host could publish a replacement container
digest unless the client pins digests locally. When a client performs every check
available today, it proves that its TLS session reaches a genuine Google Confidential
Space virtual machine running an expected TrustedRouter gateway container image with
debugging and memory monitoring disabled.

## Impact

### Gap 1: Unattested downstream model host

- **Who:** A downstream model provider, its operators, or an attacker who compromises
  the downstream inference cluster.
- **What they do:** Read, log, modify, or train on prompts and completions forwarded
  by the TrustedRouter gateway.
- **What they get:** Full plaintext prompts, system instructions, and model outputs.
- **What stops it today:** Nothing cryptographic; confidentiality past the gateway
  depends on provider contracts and data-handling policies rather than hardware
  attestation.

The gateway proves what forwards the request, not what runs the model.

### Gap 2: No client-to-model end-to-end encryption

- **Who:** Any party with access to the downstream inference hop, or a compromised
  gateway container image accepted by policy.
- **What they do:** Inspect prompt and completion text in memory or on the downstream
  connection after the gateway terminates client TLS.
- **What they get:** Plaintext request and response payloads for every API call.
- **What stops it today:** SPKI-pinned TLS prevents a network attacker from
  intercepting traffic between the client and the gateway, but no encryption layer
  protects content beyond the gateway.

TLS protects transport to the gateway; it does not prevent the gateway or the
downstream provider from reading prompt bodies.

### Gap 3: Cloud-mediated OIDC attestation trust root

- **Who:** Google Cloud's Confidential Space attestation signing service, or an
  attacker who compromises its signing keys or OIDC discovery endpoint.
- **What they do:** Sign an attestation token claiming a container runs in a
  production Confidential Space virtual machine when it does not.
- **What they get:** Acceptance of a forged gateway identity by clients that verify
  only the OIDC JWT signature.
- **What stops it today:** Clients verify the token against Google's official OIDC
  discovery and JWKS endpoints over HTTPS, check issuer, audience, expiry, Secure
  Boot, debug state, and hardware model claims, and bind the token to a fresh client
  nonce and the live TLS leaf certificate; direct verification against Intel or AMD
  silicon root certificates is not exposed.

Because Google Confidential Space issues an OIDC JWT instead of raw Intel TDX or AMD
SEV-SNP quotes, clients rely on Google as the attestation verifier rather than
verifying silicon signatures directly.

### Gap 4: HTTPS release manifest instead of transparency-logged signatures

- **Who:** An operator or attacker with write access to the HTTPS host that serves the
  gateway release manifest.
- **What they do:** Add a malicious container image digest to the published release
  manifest so clients accept an unauthorized gateway build.
- **What they get:** Client trust for an unreviewed gateway container that can log or
  exfiltrate prompts before forwarding them.
- **What stops it today:** Operators can pin accepted container image digests locally
  in client configuration, which ignores the remote manifest; without local pins,
  verification depends on HTTPS transport integrity and repository access controls
  rather than Sigstore or Rekor transparency proofs.

An HTTPS manifest can change silently without an immutable public transparency log.

---

## Technical Background

TrustedRouter serves `GET /attestation?nonce=<64-hex>` from `api.trustedrouter.com`.
The endpoint returns a compact RS256 OIDC Entity Attestation Token (JWT) minted by
Google Cloud Confidential Space (`iss: "https://confidentialcomputing.googleapis.com"`,
`aud: "quill-cloud"`).

The JWT contains:

- `eat_nonce`: an array that commits to the client-supplied challenge nonce and the
  SHA-256 hash of the gateway's live X.509 leaf certificate DER (`Leaf.Raw`).
- `hwmodel` (`GCP_INTEL_TDX`), `swname` (`CONFIDENTIAL_SPACE`), `secboot` (`true`),
  `dbgstat` (`disabled-since-boot`), and
  `submods.confidential_space.monitoring_enabled.memory` (`false`).
- `submods.container.image_digest` (`sha256:<64-hex>`) and
  `submods.container.image_reference`
  (`us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:...`).
- `tdx`: Google-evaluated Intel TDX TCB status (`gcp_attester_tcb_status`,
  `gcp_attester_tcb_date`, `tcb_evaluation_data_number`).

Signing keys are discovered from
`https://confidentialcomputing.googleapis.com/.well-known/openid-configuration`.
Accepted container digests for rolling deploys are published at
`https://trust.trustedrouter.com/gcp-release.json`.

## Detailed Gap Analysis

In `teep`:

- All core Tier 1, Tier 2, and Tier 3 model-host factors (`tee_quote_present`,
  `tee_cert_chain`, `tee_quote_signature`, `tee_reportdata_binding`,
  `nvidia_payload_present`, `e2ee_capable`, `e2ee_usable`, `cpu_gpu_chain`,
  `measured_model_weights`, `cpu_id_registry`) fail honestly because TrustedRouter
  supplies no model-host evidence. They are listed in
  `TrustedRouterDefaultAllowFail` so every report states the gaps clearly while
  still allowing gateway-verified usage.
- Tier 4 gateway factors and channel binding (`nonce_match`, `tls_key_binding`,
  `gateway_nonce_match`, `gateway_tee_quote_present`, `gateway_tee_quote_structure`,
  `gateway_tee_cert_chain`, `gateway_tee_quote_signature`,
  `gateway_tee_debug_disabled`, `gateway_tee_measurement`,
  `gateway_tee_hardware_config`, `gateway_tee_reportdata_binding`,
  `gateway_tee_tcb_current`, `gateway_tee_tcb_not_revoked`) are all enforced by
  default.
- Verification rejects non-RS256 headers, critical header extensions, expired tokens,
  wrong issuer or audience, enabled debug or memory monitoring, disabled Secure Boot,
  mismatched nonces, mismatched live TLS leaf certificate hashes, revoked or
  out-of-date TDX TCB status, and unexpected container repositories or digests.

## Remediation

- **Operators using `teep` today:** Pin accepted gateway container digests locally
  with `gateway_image_digest_allow` under `[providers.trustedrouter.policy]` (or run
  `teep verify trustedrouter --model <model> --update-config` after inspecting the
  container digest against audited source builds). This removes runtime reliance on
  `trust.trustedrouter.com/gcp-release.json` and enables offline digest verification.
- **TrustedRouter platform:**
  1. Sign release manifests and container digests with Sigstore/Fulcio and record them
     in Rekor so clients can verify build provenance against an append-only
     transparency log.
  2. Expose raw hardware attestation quotes (or Confidential Space quote collateral)
     if Google Confidential Space adds direct silicon-verifiable evidence.
  3. For models that run on attested TEE backends, relay backend hardware attestation
     and support client-to-model end-to-end encryption so prompts remain encrypted
     through the gateway.
