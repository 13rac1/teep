# TrustedRouter Provider Support

TrustedRouter routes OpenAI-compatible requests through a gateway running inside
Google Cloud Confidential Space (`https://api.trustedrouter.com`). `teep` verifies
the gateway's Google Confidential Space OIDC EAT/JWT, checks that the live TLS leaf
certificate is bound into the signed token, and pins proxy inference traffic to that
certificate's SPKI.

TrustedRouter attests only the gateway. It provides no hardware attestation for the
downstream model host that runs inference and has no client-to-model E2EE protocol.
All core model-host factors fail visibly in the report. See
[TrustedRouter Gateway: Attested Confidential Space Gateway, Unattested Inference Host](../../attestation_gaps/trustedrouter_gateway.md)
for the full threat-model analysis.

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
