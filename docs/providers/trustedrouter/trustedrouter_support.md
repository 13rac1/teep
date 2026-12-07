# TrustedRouter Provider Support

TrustedRouter routes OpenAI-compatible requests through a gateway running inside
Google Cloud Confidential Space (`https://api.trustedrouter.com`). `teep` verifies
the gateway's Google Confidential Space OIDC EAT/JWT, checks that the live TLS leaf
certificate is bound into the signed token, and pins proxy inference traffic to that
certificate's SPKI.

The gateway attestation alone identifies no downstream host. Some responses
carry provider evidence; verify it separately after inference as described
below. This does not change pre-send factors or provide client-to-model E2EE.
See the [gateway threat model](../../attestation_gaps/trustedrouter_gateway.md).

## Verify a stapled response

For Chat Completions, pin the upstream provider, disable fallback, and send
`X-Inference-Receipt: <fresh caller nonce>` and `X-Upstream-Attestation: true`.
Keep the nonce you generated and the exact request and response bytes. For JSON,
also keep the compact receipt from the response header. Do not reformat JSON.

Pin the Ed25519 receipt key ID **independently**: for example, obtain the
`kid` from `/receipt-key` over a TLS connection pinned to the previously
attested gateway instance. It is the unpadded base64url SHA-256 of the raw
public key, not the TLS certificate fingerprint. Do not copy it from the
receipt under test. A different replica or rotated key can produce a mismatch:
do not replace the pin from the response. This command takes an established
pin; it does not authenticate an embedded gateway JWT or discover a signing key.

```sh
teep verify-staple --provider tinfoil --model "$MODEL" --nonce "$NONCE" \
  --key-id "$TRUSTED_RECEIPT_KID" --request request.json \
  --response response.json --receipt receipt.jws
```

For Chutes use `--provider chutes`. For streaming, supply the original SSE
body as `--response` and omit `--receipt`. Run within five minutes of receipt
issuance. A missing attachment, a different provider or model, a bad signature,
an unrecognized measurement, unavailable collateral, or a truncated stream
fails verification. The verifier sends no inference traffic. It uses public
endorsement services and, for Chutes, sends GPU evidence to NVIDIA NRAS.

| Evidence | What teep independently checks |
| --- | --- |
| Both | Pinned-key gateway signature, issuer, caller nonce, request and response digests, model, provider, verification interval and digest of the exact attached bytes. For SSE, event count and terminal receipt before `[DONE]`. |
| Tinfoil | AMD-signed SNP report, debug/guest policy and TCB, TLS public key in REPORT_DATA, and the matching measurement in the attached Sigstore release for `tinfoilsh/confidential-model-router`. This identifies Tinfoil's router, not model weights or a GPU. |
| Chutes | Intel TDX signature, collateral, TCB and sek8s measurement policy; the signing certificate and ML-KEM-768 key bound by REPORTDATA; the signed evidence body; every supplied GPU's SPDM signature and requester nonce; and the signed NVIDIA NRAS verdict. |

The gateway signs the inference and names the Chutes instance. The hardware
binds the **gateway's** challenge and provider key, not the client's nonce
or prompt. The provider did not sign the output. This is evidence after the
request, not permission to send secrets before verification. It neither
removes the need to trust the gateway for routing nor changes the
[NanoGPT Chutes restrictions](../../attestation_gaps/nanogpt_chutes_evidence.md).

## Configuration

```toml
[providers.trustedrouter]
base_url = "https://api.trustedrouter.com"
api_key_env = "TRUSTEDROUTER_API_KEY"
e2ee = false
```

Setting `TRUSTEDROUTER_API_KEY` alone activates the provider with `base_url =
"https://api.trustedrouter.com"` and `e2ee = false`. Setting `e2ee = true` is
refused at startup because TrustedRouter has no E2EE protocol.

To verify gateway attestation without an API key, add `[providers.trustedrouter]`
with `base_url = "https://api.trustedrouter.com"` and run:

```bash
teep verify trustedrouter --model openai/gpt-4o-mini
```

When `TRUSTEDROUTER_API_KEY` is set, `teep verify` also runs a live SPKI-pinned
TLS-only streaming chat probe (`tls_inference`) against `/v1/chat/completions`.

## Attestation Evidence and Binding

`GET https://api.trustedrouter.com/attestation?nonce=<64-hex>` returns a compact
RS256 JWT issued by Google Cloud Confidential Space
(`https://confidentialcomputing.googleapis.com`).

`teep` verifies:

1. **JWT header and signature:** Requires `alg == "RS256"`, non-empty `kid`, and no
   `crit` header parameter. Discovers the JWKS endpoint from
   `https://confidentialcomputing.googleapis.com/.well-known/openid-configuration`,
   restricts the discovered JWKS host to `www.googleapis.com` or
   `confidentialcomputing.googleapis.com`, verifies the RS256 signature, and retries
   once on key rotation.
2. **Claims and temporal validity:** Verifies required `exp` (unexpired), `nbf`
   (within 60s skew), `iss == "https://confidentialcomputing.googleapis.com"`,
   `aud` contains `"quill-cloud"`, `swname == "CONFIDENTIAL_SPACE"`,
   `secboot == true`, `dbgstat == "disabled-since-boot"`,
   `submods.confidential_space.monitoring_enabled.memory == false`, and `hwmodel` in
   `{GCP_INTEL_TDX, GCP_AMD_SEV, GCP_AMD_SEV_ES, GCP_AMD_SEV_SNP}`.
3. **Nonce and TLS leaf certificate binding:** Verifies in constant time that
   `eat_nonce` commits to both the 32-byte client challenge nonce and the SHA-256
   hash of the gateway's live TLS leaf certificate (`PeerCertificates[0].Raw`).
   Because the leaf certificate is cryptographically committed in the signed JWT,
   its SubjectPublicKeyInfo (`tls_key_binding`) is pinned for inference connections
   in `teep serve` and `teep verify`.
4. **TDX TCB status:** For `GCP_INTEL_TDX`, checks `tdx.gcp_attester_tcb_status`
   (`UpToDate` or `SWHardeningNeeded` pass; `OutOfDate`, `Revoked`, or absent fail).
   This reflects Google's OIDC-attested TCB evaluation, not direct Intel PCS
   collateral.
5. **Gateway container image digest:** Checks `submods.container.image_reference`
   against `us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi` and
   checks `submods.container.image_digest` against either local
   `gateway_image_digest_allow` pins or the remote HTTPS release manifest.

## Release Policy and Local Pinning

By default in online mode, `teep` fetches
`https://trust.trustedrouter.com/gcp-release.json` and accepts any digest listed in
`image_digest` or `accepted_image_digests` (supporting rolling deployments). This
manifest is fetched over HTTPS and is not Sigstore-signed; report details state this
explicitly.

Operators who want to eliminate runtime reliance on `trust.trustedrouter.com` (or
enforce digest matching in `--offline` mode) can pin digests in TOML:

```toml
[providers.trustedrouter.policy]
gateway_image_digest_allow = [
  "sha256:4d3779abfc121270efbc96b94a43c9273850f4b6ee61e0f8b2b5b53663796ea4",
]
```

`teep verify trustedrouter --model <model> --update-config` records the verified
`gateway_image_digest` into `[providers.trustedrouter.policy]`.

## Factor Summary

| Category | Factors | Default Policy |
|----------|---------|----------------|
| Channel & freshness | `nonce_match`, `tls_key_binding`, `gateway_nonce_match` | Enforced |
| Gateway attestation (Tier 4) | `gateway_tee_quote_present`, `gateway_tee_quote_structure`, `gateway_tee_cert_chain`, `gateway_tee_quote_signature`, `gateway_tee_debug_disabled`, `gateway_tee_measurement`, `gateway_tee_hardware_config`, `gateway_tee_reportdata_binding`, `gateway_tee_tcb_current`, `gateway_tee_tcb_not_revoked` | Enforced |
| Downstream model host & E2EE | `tee_*`, `signing_key_present`, `nvidia_*`, `e2ee_*`, `cpu_gpu_chain`, `measured_model_weights`, `cpu_id_registry`, `response_schema` | Allowed to fail (`TrustedRouterDefaultAllowFail`) |
| Format-inapplicable | `compose_binding`, `event_log_integrity`, `sigstore_*`, `nvswitch_binding`, `build_transparency_log`, `component_*`, `provider_signer_recognition`, `aci_*`, `gateway_tee_boot_config`, `gateway_compose_binding`, `gateway_cpu_id_registry`, `gateway_event_log_integrity` | N/A |
