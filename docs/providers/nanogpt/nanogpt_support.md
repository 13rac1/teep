# NanoGPT Provider Support

NanoGPT serves TEE models from two kinds of backend. Some run on NanoGPT's
own dstack nodes and answer with a dstack attestation of the inference host.
Others go to the dstack private-ai-gateway, a TDX CVM that forwards each
request to an upstream inference service, and answer with the gateway's
ACI/1 attestation. For an ACI/1 model teep verifies the gateway; it has no
attestation of the machine that runs the model. The shared gateway analysis
is in [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](../../attestation_gaps/aci_gateway.md),
and the limits of the ACI/1 specification are in
[ACI/1 Specification: Assurance Limits and Deployment Requirements](../../attestation_gaps/aci_specification.md).

## Configuration

```toml
[providers.nanogpt]
base_url = "https://nano-gpt.com/api"
api_key_env = "NANOGPT_API_KEY"
```

`NANOGPT_API_KEY` alone creates the provider with the base URL above and
E2EE off, as the configuration above does without `e2ee = true`. The
request then goes in plaintext over TLS to NanoGPT's servers, an
unattested hop (see [TLS and E2EE](#tls-and-e2ee)). E2EE on would serve no
NanoGPT model today: E2EE v2 cannot encrypt to a dstack-format model, and
NanoGPT does not forward E2EE v2 for ACI/1 models (observed 2026-10-30). A
user who wants to try it sets `e2ee = true` in `[providers.nanogpt]`.

## Routing

teep sends every request to `nano-gpt.com`. NanoGPT selects the backend for
the requested model; the attestation response shows which kind of backend
answered. `nano-gpt.com` is not a host of the gateway: for an ACI/1 model,
NanoGPT is an unattested hop between teep and the gateway, and its TLS key
is not in the gateway keyset.

The gateway names, in `downstream_tls_binding`, the keyset TLS entry for the
gateway hostname that the attestation request reached (ACI/1 §4.2). In the
capture of 2026-10-29 it names `api.redpill.ai`, which is not a TEE-only
hostname of the gateway: there, the gateway may route a request to an
upstream without a TEE. teep cannot see which hostname NanoGPT uses for
inference requests. SEE: [ACI/1 Gateway](../../attestation_gaps/aci_gateway.md).

## Attestation evidence and binding

`GET /v1/tee/attestation?model=<model>&nonce=<client nonce>` returns one of
these formats:

- dstack: the TDX quote of the inference host, with REPORTDATA
  that binds the [signing key address and client nonce](../../../README_ADVANCED.md#provider-comparison),
  the event log and the compose manifest.
  NanoGPT uses `signing_public_key` and accepts an event log as a JSON array
  or a JSON-encoded string.
- ACI/1, gateway variant: no echoed nonce or model, and an
  `all_attestations` list with one copy of the attestation. teep parses it
  with the shared ACI/1 parser (`internal/provider/aci`), which requires that
  copy to equal the top-level fields. Observed on 2026-10-29 for
  `TEE/gemma-4-26b-a4b-uncensored`.
- Chutes evidence response: a top-level `evidence` list with one entry per
  instance, and `failed_instance_ids` and `excluded_instance_ids`. Observed
  on 2026-11-12 for 10 of 20 models. SEE: [Chutes evidence](#chutes-evidence).

teep does not read the older `attestation_type` form of Chutes (an
`all_attestations` list of instances with their `e2e_pubkey`): no provider
sent it in the 2026-11-13 capture run, so its body is an unknown format, and
Chutes evidence with an `attestation_type` member is refused.

For a model that Tinfoil serves, NanoGPT gives no nonce-bound attestation:
it answers HTTP 400, and teep fails with that status and NanoGPT's error
text.

The quote of either Chutes form is checked with the Chutes REPORTDATA
binding, `SHA256(nonce_hex + e2e_pubkey)` (`chutes.ReportDataVerifier`), in
`teep verify` and `teep serve`.

### Chutes evidence

NanoGPT relays the Chutes evidence response without the instance list, so
no member names an `e2e_pubkey`. teep cannot check that any quote binds the
client nonce, and nothing names the instance that serves the request. SEE:
[NanoGPT Chutes Evidence: No Nonce Binding, No Serving Instance](../../attestation_gaps/nanogpt_chutes_evidence.md).

`chutes.ParseEvidence` parses the response:

- Every entry must pass the checks of the Chutes attested-session path:
  `tee_type` is `tdx`, a `signature` is present, and `attested_body` holds
  the quote of the entry and the nonce of the request. teep does not verify
  the signature: Chutes does not publish its key.
- `failed_instance_ids` and `excluded_instance_ids` are required. An empty
  instance id, or an id in two places (two entries, one list twice, or an
  entry and a list), refuses the response.
- A non-empty `failed_instance_ids` or `excluded_instance_ids` is logged at
  warn level and is not refused. Their meaning is assumed from the member
  names: Chutes does not document it.
- teep reports the first instance, with no signing key, and the number of
  listed instances (`Candidates: 1/n evaluated`).
- `nonce_match` fails: only the unverified `attested_body` states the
  nonce, and no quote binds it. The factor is allowed for NanoGPT.
- `nvidia_claims` fails: the GPU evidence is not verified, because its
  requester nonce needs the `e2e_pubkey`.
- Members that teep does not know go to `response_schema`.
- The evidence is bounded at 64 instances. The 8 MiB read limit applies to
  every NanoGPT attestation response, because teep reads the body before
  it detects the format. The largest body observed on 2026-11-12 was
  2,956,002 bytes, and the most instances observed were 43.

`signing_key_present`, `e2ee_capable` and `nvidia_claims` fail and are
enforced, so a model that answers with this format is blocked.

For an ACI/1 response:

- The gateway TDX quote is verified in the gateway tier against the gateway
  measurement policy shared with Venice and Phala Cloud
  (`aci.GatewayMeasurementPolicy`); its REPORTDATA binds the gateway signing
  key and the client nonce (`gateway_tee_reportdata_binding`, enforced).
- The gateway variant echoes no nonce: `nonce_match` and
  `gateway_nonce_match` fail and are allowed (`NanoGPTACIDefaultAllowFail`).
  Freshness rests on `gateway_tee_reportdata_binding`, and the GPU evidence
  nonce on `nvidia_nonce_client_bound`, both enforced.
- [`aci_keyset_binding`](../../attestation_gaps/aci_gateway.md#aci-encryption-suites)
  fails because the compatibility quote omits the full keyset digest.
  NanoGPT allows this failure by default on ACI routes. An explicit
  `allow_fail` list that omits this factor blocks these routes.
- `aci_key_custody` recomputes the workload keyset digest and verifies the dstack-KMS
  custody chain to the KMS root and gateway app id that Venice and Phala
  Cloud share (`aci.GatewayPins`).
- The [session and response checks](../../attestation_gaps/aci_gateway.md#compatibility-session-and-receipt-evidence)
  fail under default policy. Teep reports the session failures during
  verification and the response failures after a completed exchange.
- `aci_backend_named` fails: the attestation binds no backend for the
  requested model.

## TLS and E2EE

The standalone ACI probe sends its encrypted test request only after
teep evaluates the report policy, verifies the gateway key binding,
and checks custody, keyset expiry and GPU admission. `verify` and `serve` enforce
custody by default and support the same [KMS identity exception](../../attestation_gaps/aci_gateway.md#aci-encryption-suites).
An enforced failure
prevents the probe even when the server has an API key.

E2EE is off by default for NanoGPT. Without it, teep sends the whole
request in plaintext over TLS to `nano-gpt.com`: NanoGPT's servers, which no
attestation covers, read the prompt, and so does whatever NanoGPT forwards
it to (the attested dstack host of a dstack-format model, or, for an ACI/1
model, the gateway, which decrypts by design, and the inference host
behind it).

With `e2ee = true`, teep encrypts NanoGPT chat requests for ACI/1 models
with E2EE v2 of the gateway, the secp256k1 suite, to the gateway E2EE key
that the gateway quote binds. The field coverage and the fail-closed rules
are in
[API support](../../api_support.md#phala-cloud-and-nanogpt-aci1-private-ai-gateway).
NanoGPT must forward the E2EE v2 headers, the encrypted fields and the
model name to the gateway unchanged: the gateway decrypts a request field
only under the model and request context that teep encrypted it with, and a
plaintext response fails. E2EE v2 protects encrypted request fields.
The request does not bind the reply key. NanoGPT can substitute its
own `X-Client-Pub-Key` and read the response. It can also
encrypt response fields of its own to teep's public key, or drop, reorder
and repeat chunks, and teep cannot detect it until it verifies the signed
ACI receipt. Under ACI/1 §7.6 a receipt is fetched with the API key that
made the request, which is NanoGPT's key, so teep cannot fetch the receipts
of NanoGPT requests. A model that answers with the dstack or Chutes
format fails closed while E2EE is enabled: `teep serve` refuses the request
with "E2EE v2 requires an ACI/1 attestation".

Requests go over TLS 1.3 to `nano-gpt.com`, with WebPKI and Certificate
Transparency enforced. No attestation binds the TLS key of `nano-gpt.com`.

## Supply chain

`nanogpt.SupplyChainPolicy` lists the dstack backend images in the model tier
and the gateway images (`aci.GatewayImages`) in the gateway tier, all
compose-pinned: the quote's MRConfigID measures the compose manifest.

## Factor enforcement

An ACI/1 response selects `NanoGPTACIDefaultAllowFail`: the list shared with
Venice (`ACIDefaultAllowFail`) and the two nonce factors. Other formats keep `NanoGPTDefaultAllowFail`.

## Known limitations

- For an ACI/1 model, the machine that runs the model is not attested, and
  NanoGPT is an unattested hop in front of the gateway. With E2EE it still sees
  the top-level `model`, `messages[].name`, `stop`, `tool_choice` and the top-level `function_call` (which name a function), and other
  [supported request parameters](../../api_support.md#aci-chat-request-fields).
  Teep refuses unknown request fields when ACI encryption is enabled.
- teep does not check `X-ACI-Keyset-Digest` on NanoGPT responses: the
  gateway variant binds the signing key, not the keyset digest, so teep
  has no hardware-bound digest to compare with.
- NanoGPT can read, forge, drop, reorder or repeat responses under v2.
- E2EE v2 encrypts only message content in requests. Teep refuses
  [unsupported free text](../../api_support.md#phala-cloud-and-nanogpt-aci1-private-ai-gateway),
  including nonempty `messages[].reasoning` and `messages[].reasoning_content`.
  Teep also refuses responses with tool calls.
- E2EE is off by default for NanoGPT, so NanoGPT's servers read the
  prompt. With `e2ee = true` teep sends message content as ciphertext.
  Teep cannot fetch NanoGPT's receipts.
- NanoGPT does not forward E2EE v2: a live E2EE v2 request on 2026-10-30 (`TEE/gemma-4-26b-a4b-uncensored`) received an SSE stream whose second chunk carried `choices.0.delta.content` in plaintext. teep refused the response (`e2ee_usable` failed: "expected encrypted string but not recognised"). The request content left teep as ciphertext. The gateway did not encrypt the response: this is consistent with NanoGPT not forwarding the E2EE v2 headers, or not forwarding the request to the gateway; a changed model would have made the gateway refuse the request instead. Until NanoGPT forwards E2EE v2, a NanoGPT ACI/1 model does not serve while E2EE is enabled.
- The TLS key of `nano-gpt.com` is not bound to any attestation.
- NanoGPT fetched the observed gateway attestation through `api.redpill.ai`,
  which is not TEE-only.
- NanoGPT gives no nonce-bound attestation for models that Tinfoil serves.
- A model that answers with the Chutes evidence response is blocked: the
  response names no instance key and no serving instance.

## Test coverage

- **Gateway ACI/1 replay and custody:**
  [`internal/integration/gateway_aci_test.go`](../../../internal/integration/gateway_aci_test.go),
  [`internal/proxy/gateway_aci_test.go`](../../../internal/proxy/gateway_aci_test.go),
  and [`internal/provider/nanogpt/aci_test.go`](../../../internal/provider/nanogpt/aci_test.go)
  replay captured `nano-gpt.com` ACI/1 evidence and verify gateway custody pins
  and image policy.
- **E2EE v2 encryption and format checks:**
  [`internal/provider/aci/e2ee_test.go`](../../../internal/provider/aci/e2ee_test.go),
  [`internal/e2ee/aciv2_test.go`](../../../internal/e2ee/aciv2_test.go),
  [`internal/verify/e2ee_aciv2_test.go`](../../../internal/verify/e2ee_aciv2_test.go),
  and [`internal/proxy/aciv2_cache_test.go`](../../../internal/proxy/aciv2_cache_test.go)
  verify ACI v2 AAD vectors, round trips, and fail-closed rejection of non-ACI
  formats.
- **Relayed Chutes evidence and Tinfoil rejection:**
  [`internal/provider/nanogpt/chutes_evidence_test.go`](../../../internal/provider/nanogpt/chutes_evidence_test.go),
  [`internal/provider/chutes/evidence_test.go`](../../../internal/provider/chutes/evidence_test.go),
  [`internal/provider/nanogpt/nanogpt_test.go`](../../../internal/provider/nanogpt/nanogpt_test.go),
  and [`internal/provider/registry/registry_test.go`](../../../internal/provider/registry/registry_test.go)
  cover relayed Chutes evidence validation, HTTP 400 Tinfoil handling, and
  registry construction.
