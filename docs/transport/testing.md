# Transport verification and provider migrations

This document maps transport security invariants to their test suites,
describes live validation workflows, and lists checks required when adding a
provider or upgrading Go. Repository-wide testing rules — factor enforcement,
TLS and cryptographic harnesses, parameterized scale bounds, `-count=1` live
opt-in, and offline fixture limits — live in [docs/testing.md](../testing.md).

Transport tests must verify authentication before transmission, isolation
between concurrent clients, and bounded resource use using TLS test servers and
production cryptographic code paths.

## Required scenarios

| Contract area | What tests verify | Primary test suites |
| --- | --- | --- |
| TLS, SPKI pinning, CT, and redirects | Reject SPKI mismatch before sending bytes; validate RFC 6962 and tiled CT logs (state, type, temporal interval, timestamps, malformed entries, and embedded offline log list); enforce HTTPS proxy auth before `CONNECT`; block redirects with zero target requests | `internal/tlsct/pinned_test.go`, `internal/tlsct/checker_test.go`, `internal/tlsct/embedded_log_list_test.go`, `internal/tlsct/tiled_logs_test.go`, `internal/tlsct/pinned_proxy_test.go`, `internal/tlsct/redirect_test.go`, `internal/proxy/redirect_internal_test.go` |
| Socket budgets, HTTP/2 limits, and cleanup | Bound physical sockets independently of Go HTTP/2 stream limits; return HTTP 503 with `Retry-After: 1` without retry or negative caching; release all permits on pool cleanup and `Server.Close`; forward `CloseIdleConnections` through wrappers | `internal/tlsct/http2_limits_test.go`, `internal/tlsct/budgeted_pool_test.go`, `internal/tlsct/shared_budget_test.go`, `internal/tlsct/attestation_alignment_test.go`, `internal/config/attestation_client_test.go`, `internal/tlsct/stream_lifetime_test.go` |
| Unified `authorizationStore` lifecycle | Singleflight coalescing, bounded admission, panic isolation, generation-scoped invalidation, LRU eviction by recency, TTL and ACI `not_after` expiry, NRAS 10-second leeway and admission recheck, Explore cooldown and 503 preservation, and read-only `/v1/tee/report` isolation | `internal/proxy/authorization_internal_test.go`, `internal/proxy/authorization_eviction_test.go`, `internal/proxy/authorization_wait_test.go`, `internal/proxy/authorization_near_keys_test.go`, `internal/proxy/authorization_venice_test.go`, `internal/proxy/explore_cooldown_test.go`, `internal/proxy/explore_authorization_test.go`, `internal/proxy/explore_internal_test.go` |
| Request preparation, retries, and rejections | Exact `KeyRejection` parsing (single `Content-Type`, 64 KiB bound, duplicate-member rejection), `GetBody == nil` preventing HTTP/2 POST replay, single-attempt enforcement when `AllowAuthorizedRetry` is false, outer-proxy vs. origin TLS error scoping, and collateral retry policy | `internal/provider/inference_test.go`, `internal/provider/key_rejection_test.go`, `internal/provider/key_rejection_duplicates_test.go`, `internal/proxy/http2_protocol_test.go`, `internal/proxy/authorized_retry_policy_test.go`, `internal/proxy/authorized_proxy_failure_test.go`, `internal/proxy/collateral_retry_test.go`, `internal/tlsct/inference_retry_test.go` |
| Streaming completion, reassembly, and writer lifecycle | NEAR `[DONE]` and trailing-line 64 KiB budget, EHBP frame boundaries and single nonce header, 10 MiB and 32 MiB bounds, non-200 2xx refusal, downstream flush and write errors, cancellation vs. independent failure classification, and schema vs. decryption error separation | `internal/e2ee/sse_completion_test.go`, `internal/e2ee/reassembly_limit_test.go`, `internal/e2ee/reassembly_once_test.go`, `internal/proxy/authorized_failure_test.go`, `internal/proxy/authorized_read_failure_test.go`, `internal/proxy/response_flush_test.go`, `internal/proxy/response_lifetime_test.go`, `internal/proxy/authorized_logging_test.go`, `internal/proxy/authorized_diagnostic_logging_test.go` |
| Chutes material-pool failover | Concurrent cold-start coalescing, leader `singleUseMaterial` handoff, `E2EEMaterialFetcher` constant-time key checks, `MarkFailed` instance failover, pre-header header rollback, and terminal `Invalidate` | `internal/proxy/chutes_cold_start_test.go`, `internal/proxy/proxy_test.go`, `internal/proxy/authorized_inference_test.go` |
| ACI/1 v2, v2.1, and Phala Cloud | Strict event validation, MAC priority over schema errors, `X-ACI-Keyset-Digest` and signed receipts, stream draining on disconnect, throughput metric preservation, and Venice concurrent dstack/ACI replay | `internal/e2ee/aci_response_test.go`, `internal/proxy/authorized_phalacloud_test.go`, `internal/verify/tls_probe_phalacloud_test.go`, `internal/integration/venice_concurrent_formats_test.go`, `internal/integration/gateway_publication_test.go` |
| Venice routes, cooldowns, and standalone admission | Exact route matching, HTTP 429 30–60 s scoped cooldowns, restart policy isolation, standalone probe admission checks, and probe pool teardown on cancel | `internal/proxy/venice_store_test.go`, `internal/proxy/venice_completion_test.go`, `internal/provider/attestation_delay_test.go`, `internal/verify/venice_admission_test.go`, `internal/verify/venice_transport_test.go` |
| Tinfoil SEV-SNP, KDS, and capture replay | Embedded trusted-root offline replay, TUF verification cancellation, TLS 1.3 and HTTP/2 KDS retrieval, router-shared verification with bounded model views, and transport error recording and replay | `internal/provider/tinfoil/kds_test.go`, `internal/verify/ehbp_completion_test.go`, `internal/verify/capture_attempt_test.go`, `internal/verify/capture_cancellation_test.go`, `internal/capture/capture_test.go`, `internal/proxy/tinfoil_report_lookup_test.go` |

When adding a provider, add provider-specific tests covering route discovery,
live attestation peer binding, separation of gateway and model identities, and
supported endpoints. Positive integration tests must use the same factor policy
as `teep serve` and `teep verify`.

The shared proxy test server registers cleanup for both its inbound listener
and outbound clients. Main NEAR E2EE integration suites share one proxy per
policy across subtests to verify authorization reuse, while cold-start and
key-recovery suites construct fresh proxy instances.

## Validation workflow

`make integration-concurrent-providers` runs the combined online test for
`nearcloud`, `neardirect`, and `tinfoil_v3_cloud` (requiring `NEARAI_API_KEY`
and `TINFOIL_API_KEY`). It starts from an empty cache across two discovered
models per provider to verify concurrent independent verification, Tinfoil
router sharing, and second-wave authorization reuse under default factor
enforcement.

Follow [live tests, captured fixtures, and validation commands](../testing.md#live-tests-captured-fixtures-and-validation-commands)
for `make check`, offline fixture targets, authorized live `make integration`
and `make reports` runs (`-count=1`), fixture layout, and incomplete-run
reporting.

Run `make check` with `-race` across every Go version in
[CI](../../.github/workflows/ci.yml) without filtering test names so TDX
certificate-time, NRAS leeway, and collateral-capacity regressions stay covered.
When upgrading Go, explicitly verify tests for consumed POST errors, HTTP/2
stream saturation, physical socket accounting, connection waiting, and
cancellation.

Update this reference when renaming or retiring test suites, removing obsolete
entries rather than leaving broken links.

## Recorded TLS evidence

Capture replay reconstructs `resp.TLS` from recorded peer SPKI data (see
[offline fixture limits](../testing.md#live-tests-captured-fixtures-and-validation-commands)).
Missing recorded peer data fails closed through the production verifier.

NearCloud positive replay uses
`internal/integration/testdata/current/nearcloud_gateway` (captured
`2026-11-13`), and [reverify TLS tests](../../cmd/teep/reverify_tls_test.go)
confirm that overwriting the recorded gateway `PeerSPKIDER` causes production
replay to fail closed before inference.

## NearCloud routing and stale keys

- `internal/provider/nearcloud/preparer_test.go` covers concurrent authenticated
  headers, canonical encoding, TLS-only preparation, and production encryption.
- `internal/proxy/authorization_near_keys_test.go` and
  `internal/verify/near_capture_test.go` reject unbound TLS-only routing keys
  even under factor allowances.
- `internal/proxy/nearcloud_stale_key_test.go` and
  `internal/proxy/nearcloud_image_policy_test.go` verify HTTP 421 stale-key
  invalidation, late-generation isolation, and image error retention.
- `internal/proxy/nearcloud_affinity_test.go` and
  `internal/proxy/neardirect_lifecycle_test.go` cover gateway routing hints,
  lifetime route selection, eviction, and concurrent mixed-key isolation.
- Live recovery suites (`internal/proxy/integration_near_http2_test.go`,
  `internal/proxy/integration_neardirect_eviction_test.go`, and
  `internal/proxy/integration_concurrent_providers_test.go`) verify online
  HTTP/2 reuse, eviction, and key-rejection recovery.

### Phala Cloud encrypted chat

Run `make integration-phalacloud` with `PHALA_API_KEY` (default model
`qwen/qwen4-35b-a3b`; override with `PHALA_MODEL`). The
[Phala Cloud integration tests](../../internal/proxy/integration_phalacloud_test.go)
start a fresh online proxy per case, requiring complete replies, gateway
verification, and passing encryption and receipt counters in `exchange_checks`.

`aci_x25519_derivation` and `aci_request_transformation_verified` remain
allowed under default policy, and `/v1/embeddings` must fail locally with HTTP
403 (`e2ee_not_covered`) while E2EE is enabled.

### Venice live routes

Export only `VENICE_API_KEY` and confirm the active catalog against the
[Venice guide](../providers/venice/venice_support.md) before running.
`make integration-venice` targets `e2ee-glm-5-3-flash` (`near-v4` by default)
and `VENICE_E2EE_MODEL=e2ee-glm-5-3-p` targets ACI/1 compatibility
(`make report-venice` and `make report-venice-aci` use the same defaults).

Each live test uses online verification: encrypted `e2ee-glm-5-3-flash` cases
use Venice's default `near-v4` route (requiring gateway and model quotes,
`REPORTDATA` binding, compose-manager quote/TCB checks, and sealed
`tool_choice: "auto"` tool calls), while ACI cases require a gateway quote,
`REPORTDATA` binding, key custody, and visible allowed failures for absent
model-host evidence. Encrypted cases require a confirmed encrypted response;
`NonStream` and `Streaming` controls explicitly disable E2EE using `v1` routes.
`TestIntegration_VeniceV4` exercises Venice's default `near-v4` route on
`e2ee-deepseek-v4-1-flash-1017` for buffered and streaming text chat and sealed
`tool_choice: "auto"` tool calls.
