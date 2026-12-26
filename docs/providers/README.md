# Provider Architecture and Documentation

This directory holds per-provider support and attestation documentation. This
document owns the provider-construction contract, the `teeplint` provider-name
checks, routing and discovery invariants, reference entry points, and the
checklist for per-provider documentation. Shared HTTP, TLS, authorization caching, retry, and shared
inference-diagnostic contracts live in
[the transport reference](../transport/README.md), and repository-wide
sensitive-data logging rules live in
[sensitive data and loggable metadata](../sensitive_data.md); provider
documents link to those contracts rather than duplicating them.

## Provider-Independent Rules

Only provider construction (`registry.New` in
[internal/provider/registry/registry.go](../../internal/provider/registry/registry.go))
selects code by provider name. Outside `internal/provider/registry`, no code
compares a provider's name to branch on behavior, so adding a provider cannot
silently miss name-keyed branches and every provider with the same capability
receives identical enforcement. Static provider defaults and startup
provider-specific configuration validation are the exception because each
provider has distinct defaults and origin formats (`internal/config` provider
defaults in `knownProviderDefaults`, default `allow_fail` lists, and startup
`neardirect` origin validation; `internal/defaults` measurement defaults; and
`internal/verify/factory.go` `providerEnvVars`).

When one provider needs a behavior or rule, add a field on `provider.Provider`
(such as `UsesTLSBinding`) that every case in `registry.New` sets, and apply
the rule to every provider that sets that field.

- `teeplint` (run by `make check`) fails on an `==`, `!=`, or tagged `switch`
  `case` with a provider name as a string literal outside
  `internal/provider/registry` (excluding `*_test.go` and `testdata`), on a case
  of `registry.New` that does not set a checked field, and on a `registry.New`
  default error that omits a provider name.
- `teeplint` does not see a named constant, a `strings` or `slices` function,
  or a map keyed by the provider name. Do not use any of these forms to select
  behavior by provider name.

## Routing and Discovery Invariants

Every provider and model selection path must enforce deterministic,
single-owner routing so security, attestation, and E2EE policy cannot vary
across requests due to ambiguity:

- Resolve every request or model to exactly one provider. Reject zero-provider
  and multi-match configurations at startup rather than deferring to request
  time so misconfigurations fail before serving traffic.
- Resolve an immutable route before verification or encryption and retain it
  for authorization, transport selection, and request preparation. Never mutate
  a shared provider's endpoint or run a second discovery lookup midway through
  a request, so concurrent requests cannot corrupt each other's endpoint or
  switch backends after attestation.
- Reject missing or ambiguous dynamic discovery mappings before verification or
  encryption; startup validation does not verify the contents of later
  discovery responses.
- Never let provider or model selection depend on Go map iteration order or
  another non-deterministic ordering.
- Return a blocking error when routing prerequisites are missing instead of
  skipping checks or selecting a fallback provider.
- Cover valid single-route cases and invalid zero-route or multi-route
  configurations in tests.

## Reference Entry Points

Mirror these reference paths when adding a provider or verification logic:

- **HTTP, TLS, and retry contracts:** [the transport reference](../transport/README.md),
  including [retry contracts](../transport/retries.md),
  [redirect policy](../transport/redirects.md), and
  [provider migration tests](../transport/testing.md).
- **Provider construction:** `registry.New` in
  `internal/provider/registry/registry.go`.
- **Attestation verification:** `Server.fetchVerified` in
  `internal/proxy/proxy.go` and `runEvidence` in `internal/verify/verify.go`.
- **Proxy inference handlers:** `Server.handleEndpoint` in
  `internal/proxy/proxy.go` and `Server.handleAuthorizedEndpoint` in
  `internal/proxy/authorized_inference.go`.

## Supported Providers

| Config Name | Mode and Notes | Documentation |
|---|---|---|
| `neardirect` | Direct TLS-bound (`UsesTLSBinding: true`) | [NEAR attestation](near/near_attestation.md) |
| `nearcloud` | Gateway TLS-bound (`UsesTLSBinding: true`) | [NEAR attestation](near/near_attestation.md) |
| `chutes` | Multi-instance E2EE via unattested relay (`UsesTLSBinding: false`) | [Chutes provider support](chutes/chutes_support.md) |
| `venice` | ACI/1 gateway and dStack (`UsesTLSBinding: false`) | No provider support doc yet; see [API support](../api_support.md#venice) and [attestation gaps](../attestation_gaps/README.md) |
| `nanogpt` | dStack, Chutes, and ACI/1 gateway behind unattested proxy (`UsesTLSBinding: false`) | [NanoGPT provider support](nanogpt/nanogpt_support.md) |
| `phalacloud` | Gateway TLS-bound (`UsesTLSBinding: true`) | [Phala Cloud provider support](phalacloud/phalacloud_support.md), [stream endings](phalacloud/stream_endings.md) |
| `tinfoil_v3_cloud` | Gateway TLS-bound (`UsesTLSBinding: true`) | [Tinfoil provider support](tinfoil/tinfoil_support.md) |
| `tinfoil_v3_direct` | Direct TLS-bound (`UsesTLSBinding: true`); currently refused by `registry.Disabled` | [Tinfoil provider support](tinfoil/tinfoil_support.md) |

## Provider Documentation Requirements

Cover every supported provider under `docs/providers/`, using
[Tinfoil provider support](tinfoil/tinfoil_support.md) as the reference for
structure and depth (do not require Tinfoil-specific mechanisms from providers
with different protocols).

When adding or changing a provider, add or update its documentation to cover:

- Configuration and defaults
- Supported endpoints and E2EE coverage (linking to [API support](../api_support.md))
- Routing and discovery
- Trust boundaries and verified guarantees, including differences between direct
  and gateway modes; distinguish what teep independently verifies from provider
  assertions and verification delegated to a gateway
- Attestation evidence and key binding
- TLS and E2EE behavior (linking to [the transport reference](../transport/README.md)
  for shared contracts)
- Supply-chain verification
- Factor enforcement and `allow_fail` defaults (consistent with
  [measurement allowlists](../measurement_allowlists.md) and
  [attestation gaps](../attestation_gaps/README.md))
- Known limitations and test coverage
