# HTTP and TLS transport

This reference defines the transport requirements for provider implementations
and changes to shared HTTP clients. Read it with the security rules in
[AGENTS.md](../../AGENTS.md) and the
[attestation architecture](../../README_ADVANCED.md).

- [Retry contracts](retries.md): when the client may repeat an inference request.
- [Redirect policy](redirects.md): outbound clients and response handling.
- [Transport testing](testing.md): provider verification scenarios and Go upgrades.
- [Sensitive data and loggable metadata](../sensitive_data.md): repository-wide
  logging rules and the allowed metadata list.
- [Provider architecture](../providers/README.md): `registry.New` capability
  fields, `teeplint` checks, and per-provider docs.

## Reuse goals

Reducing attestation overhead is a primary goal of HTTP/2 support and the
shared authorization store. HTTP/2 multiplexing reduces connection setup and
repeated TLS, certificate, and Certificate Transparency (CT) checks, while
authorization caching avoids repeated full attestation without relaxing
per-request authorization or encryption checks.

Connection lifetime and authorization lifetime are independent. One valid
authorization can cover multiple connections, and a preserved connection can
serve successive authorizations when its attested transport identity stays the
same.

## Shared requirements

Every inference request must hold a valid authorization from verified
attestation for its provider, model or route, cryptographic identity, and key
epoch. On a cache miss, the handler starts or joins shared verification; failed
enforced factors block transmission with no extra exceptions beyond explicit
policy controls (`allow_fail`, `--offline`, and debug `--force`).

### TLS 1.3, WebPKI, SPKI pinning, and CT

Every inference TLS handshake enforces TLS 1.3, system WebPKI validation, and
CT validation on public hosts before sending request bytes (teep exempts
`localhost` and loopback, private, and link-local IP addresses from CT because
public CAs cannot log certificates for them in public CT logs). For TLS-SPKI
binding, the handshake
compares the peer SPKI against the attested fingerprint in constant time before
transmitting any request data and disables TLS session resumption so every new
connection re-verifies the attested peer.

CT verification fetches Google's
[all-logs list](https://www.gstatic.com/ct/log_list/v3/all_logs_list.json),
cached in memory for 24 hours; non-200 responses fail with only the numeric
status code. In `--offline` mode, CT stays enforced across all providers using
the embedded `all_logs_list.json` snapshot in `internal/tlsct/` without making
external network requests for the log list (offline mode does not reflect CT
logs added or retired after the compiled snapshot until `teep` is updated). Signed Certificate Timestamp (SCT)
validation enforces:

- **Supported log formats:** Both RFC 6962 logs and Static CT API logs
  (`tiled_logs`) verify SCT signatures; unknown log IDs or invalid signatures
  fail.
- **Log state and type:** Only production logs (omitted `log_type` or `prod`)
  in `usable`, `qualified`, or `readonly` (when the SCT predates read-only
  transition) state count. `test`, `monitoring_only`, `retired`, pending,
  rejected, duplicate, malformed, or multi-state log entries never count.
- **Time bounds:** When a log declares `temporal_interval`, it must have start
  and end bounds covering the certificate's expiration. SCT timestamps more
  than 24 hours before `NotBefore` or more than 1 hour in the future do not
  count.
- **Single-SCT requirement:** Teep requires one valid SCT from a non-retired
  log (matching the [Chrome CT policy](https://github.com/GoogleChrome/CertificateTransparency/blob/19802ffd7e4df1ddedc1380f7cd8de8d64ad150e/ct_policy.md)
  and [Apple CT policy](https://github.com/apple/apple-root-program/blob/405544f55e81f3634fa3d2f45af889e2cee636f9/ct/ct-policy.md)
  rule that a retired-log SCT alone cannot satisfy CT).

For E2EE routes, every logical request requires a valid authorization binding
the backend encryption key, even when reusing a relay TLS connection; relay
connection reuse never extends backend authorization lifetime. NEAR Cloud
separates the attested gateway SPKI (used for TLS pinning) from the model
backend fingerprint (kept as separate evidence).

Direct AMD KDS fetches to `kdsintf.amd.com` are the sole TLS 1.2 without CT
exception in `internal/tlsct` (`NewTLS12FallbackTransport`) because AMD KDS
does not support TLS 1.3. Tinfoil SEV-SNP collateral uses embedded AMD signing
chains and a VCEK proxy over the standard TLS 1.3 and CT client with HTTP/2;
see [Tinfoil certificate retrieval](../providers/tinfoil/tinfoil_support.md#amd-certificate-retrieval).

## Routes and authorizations

### Route resolution and authorization identity

Every request resolves an immutable route before verification or encryption and
never mutates a shared provider's endpoint. Discovery rejects ambiguous model
mappings, and discovery refreshes share bounded work without authorizing stale
mappings on refresh failure.

Authorization identity is scoped by provider, model, protocol (separating
NearCloud [sealed v4 chat](../api_support.md#nearcloud-sealed-chat) from v3,
and Venice `v1` from `near-v4`), and route authority. Tinfoil Cloud is the
exception: its evidence attests a model-independent router, so models share one
provider-and-authority authorization generation while retaining per-model E2EE
report views (bounded to 1,000 views per router).

NearDirect selects one indexed authority per model for the provider lifetime
using its 5-minute metadata cache only for initial selections. Established
routes, re-attestation, eviction, and report reads perform no recurring
discovery, and one backend failure never invalidates other models; see the
[NEAR route contract](../providers/near/near_attestation.md#neardirect-backend-selection).

### Authorization lifetimes and provider modes

All providers share the single proxy `authorizationStore`, which publishes the
verification report, authenticated encryption key, and transport identity as
one atomic generation. No independent report cache or signing-key cache exists.

- **TLS-binding providers (`neardirect`, `nearcloud`, `phalacloud`,
  `tinfoil_v3_cloud`, `tinfoil_v3_direct`):** Reuse an authorization while its
  attested SPKI and required encryption keys stay valid, until invalidation,
  eviction, or process exit (in both online and `--offline` modes). Evidence
  expiration alone does not trigger renewal.
- **Non-TLS-binding providers (`venice`, `chutes`, `nanogpt`):** Share the same
  `authorizationStore` without a TLS SPKI pin, using the shared unpinned pooled
  TLS client and a 1-hour `AttestationCacheTTL` from publication (shortened by
  an earlier ACI/1 keyset `not_after`). Report snapshots omit expired entries,
  while in-flight requests finish with the generation they acquired.
- **Chutes single-use material handoff:** On a cache miss, the leader
  verification's single-use instance and nonce hand off to at most one caller
  (guarded by `claimed atomic.Bool`, matching generation, and constant-time
  `signingKey` comparison). Subsequent callers and retries acquire fresh
  single-use material from `E2EEMaterialFetcher` and compare `mat.E2EPubKey`
  against the generation's `signingKey` in constant time, invalidating the pool
  and forcing fresh attestation on mismatch.
- **NanoGPT sticky E2EE failure:** Providers setting `StickyE2EEFailure: true`
  record per-scope sticky E2EE failures inside `authorizationStore`, blocking
  follow-up requests with HTTP 503 during cooldown and clearing the failure
  only after a fresh passing verification.
- **Explore coalescing:** `POST /explore/attest` routes every provider through
  the same coalesced, bounded `loadAuthorization` path, preserving HTTP 503
  with `Retry-After: 1` for negative-cache cooldowns, verification overload,
  and `tlsct.ErrConnectionCapacity`.

### Phala Cloud ACI/1 sessions and receipts

Phala Cloud pins its pooled transport to the canonical ACI/1 keyset TLS key for
its host. An ACI/1 workload keyset `not_after` bounds key lifetime: teep sends
no new request under a keyset from `not_after` onward and rejects missing or
invalid expiry at publication.

Each encrypted Phala Cloud request uses a fresh v2 or v2.1 session from that
authorization, pinning the verified upstream sessions in
`provider.aci_session_ids`. Both `serve` and `verify` share one ACI event
decoder that validates field names, types, and v2.1 per-event MACs before
releasing content, reassembling, or counting tokens.

A refusal of pinned sessions (`session_not_accepted`) or a missing, repeated,
or mismatched `X-ACI-Keyset-Digest` on HTTP 200 fails before relay and removes
the used generation. Every successful Phala Cloud response requires a verified
signed receipt (even with `e2ee = false`); throughput metrics update only after
the response, receipt verification, and client delivery all succeed.

The receipt `GET` uses the response identifier internally while transport and
replay logs omit the private path and any error text that could repeat it.
Receipt diagnostics keep only HTTP status, failure category, and unknown-field
counts; treat local captures as private because replay retains the URL and
body (see [sensitive data](../sensitive_data.md) and
[Phala Cloud receipts](../providers/phalacloud/phalacloud_support.md#receipts)).

### Verification admission, concurrency, and cancellation

In `serve`, teep checks live inference responses without sending synthetic test
chats; standalone `verify` can send a diagnostic probe. A cached E2EE pass
never excuses a later response failure, and unauthenticated or plaintext
protected content is refused even when `allow_fail` includes `e2ee_usable`.

A successful E2EE round trip promotes `e2ee_usable` on a copy of the used
generation only while that generation remains current, without extending its
TTL. A canceled NEAR field-encrypted request also promotes `e2ee_usable` when
cancellation is the sole error and at least one field decrypted over attested
TLS (keeping `status=canceled`); NEAR v4 and other protocols require a complete
authenticated response (plus receipt verification for canonical ACI).

All cryptographic admission checks remain mandatory:

- **Hardware and certificates:** TDX uses `github.com/google/go-tdx-guest`; TDX,
  SEV-SNP, and NVIDIA checks retain certificate and collateral admission rules
  (SEV retrieves VCEK evidence only; missing VLEK or trusted ASVK fails closed).
- **NRAS admission window:** Online NRAS JWT verification requires a valid
  signature and expiration with 10 seconds of clock skew, rechecked immediately
  before initial publication and before every standalone probe attempt.
  Transient admission timestamps are discarded after proxy publication.
- **Shared verification bounds:** Concurrent misses for the same key join one
  singleflight verification owned by a server context (2-minute timeout, max 16
  in-flight verifications, excess rejected with HTTP 503). One waiter's
  cancellation never cancels work for other waiters; expired or shut-down
  contexts never publish; panics fail waiters cleanly without crashing the
  server.
- **Generation-scoped outcomes:** Every request updates or removes only the
  generation it used, never a replacement. Terminal decryption failures remove
  the matching generation before error flushing or cleanup so concurrent
  callers cannot keep using a compromised key.
- **Caller deadlines:** The caller deadline limits connection acquisition,
  buffered response processing, and downstream writes (writers must implement
  `SetWriteDeadline` directly or via `Unwrap()`). A timed-out response cannot
  promote `e2ee_usable`.

Implementation: [routes](../../internal/provider/route.go),
[authorization store](../../internal/proxy/authorization.go),
[route verification](../../internal/proxy/authorized_route.go),
[downstream writer](../../internal/proxy/downstream_writer.go), and
[transport identity](../../internal/tlsct/identity.go).

### Cached report selection

Report reads never change authorization recency or the set of models observed
during inference.

`GET /v1/tee/report` requires `provider` and `model` (one value per parameter).
For TLS-binding providers, an optional `authority` parameter (`host` or
`host:port`; no URLs, paths, or credentials) selects that exact cached scope
without discovery or attestation, returning HTTP 404 if absent, evicted, or
invalidated.

Non-TLS-binding providers (`venice`, `chutes`, `nanogpt`) reject an explicit
`authority` query and return the current cached generation for their configured
authority. Without `authority` on Tinfoil Direct, lookup uses the default route
rather than a prior `prompt_cache_key` sticky backend.

### Response completion

Non-streaming HTTP 200 responses accept at most 10 MiB, and encrypted chat
reassembly bounds encrypted SSE input to 32 MiB (including comments and
framing). Teep reads `max+1` bytes to distinguish exact-limit bodies from
oversize responses and fails closed before reporting success; oversize alone
does not invalidate shared authorization.

If the SSE scanner reads past the input limit, an authentication failure in an
earlier complete event still invalidates the used generation. Fully decrypted
EHBP responses preserve the upstream media type, including audio responses.

### When full attestation repeats

For a stable provider, model, and authority (or router authority on Tinfoil
Cloud), concurrent clients share one cached authorization. At capacity, the
store evicts the least recently used entry; in-flight attempts finish under
their caller deadlines without canceling sibling HTTP/2 streams.

| Event | Effect on attestation reuse |
|---|---|
| Previously verified evidence expires | Retain authorization. Certificate, collateral, and NRAS JWT expiration alone do not cause renewal, including after all connections close. |
| Non-TLS-binding TTL (1 hour) or ACI keyset `not_after` elapses | Next request performs full verification; report snapshots omit expired entries immediately. |
| Routing selects an authority without a cached authorization | Full verification is required for that authority (for example a different `prompt_cache_key` backend on Tinfoil Direct). |
| Origin TLS trust failure, recognized key rejection, or response authentication failure | Conditionally removes only the used generation; next attempt re-verifies per [retry contracts](retries.md#retry-and-invalidation-decisions). |
| HTTPS forward-proxy handshake fails | Fails without retry and retains origin authorization (no origin handshake occurred). |
| Authorization is evicted or proxy restarts | Full verification runs on cache miss; caches are not shared across processes. |
| Shared verification fails | After collateral retries complete, terminal failures start negative-cache cooldown; shared-context cancellation and local capacity errors never record cooldowns. |

Opening another connection, reconnecting after idle close, network I/O errors,
client cancellation, and local socket-capacity rejection all retain valid
authorization while every new TLS handshake re-verifies the authorized peer.

Upstream inference runs on teep's bounded attempt context (incorporating any
caller deadline) rather than directly on the client request context. Client
disconnect before content delivery cancels the attempt; for Phala Cloud
post-delivery stream-drain and receipt-verification rules, see
[Phala Cloud stream endings](../providers/phalacloud/stream_endings.md). Other
providers do not drain streams after client disconnect.

### Approval withdrawal

Cached authorization records approval at admission; later vendor revocation,
evidence expiry, or external supply-chain audits do not withdraw approval from
running processes.

To withdraw approval, maintainers publish an advisory and operators upgrade the
package or policy and restart every running instance. Restart clears cached
authorizations while the updated admission policy rejects the withdrawn state.
Teep has no advisory feed, auto-updater, live policy reload, or administrative
withdrawal API.

## Connection reuse and resource limits

Prefer HTTP/2 multiplexing; HTTP/1.1 peers reuse connections sequentially under
the same trust rules. Never use `Connection: close` as a per-request default
(HTTP/2 forbids it), and closing one stream must not terminate sibling streams.

Key pinned TLS connection pools by provider, authority, and attested SPKI so
distinct attestation epochs never share a pool. Models with the same transport
identity may share a pool while each request retains its own authorization.

Always construct outbound clients through `internal/tlsct` constructors so TLS
1.3, WebPKI, CT, and redirect policy cannot be bypassed (`NewPooledTransport`
alone is not a full client). Environment proxy settings (`HTTPS_PROXY`,
`NO_PROXY`) remain active: HTTPS proxies are authenticated with TLS 1.3,
WebPKI, and CT before `CONNECT`, after which the origin handshake checks the
attested SPKI under its own setup budget.

### Physical socket budgets and overload handling

Go's HTTP/2 accounting can stop counting a saturated connection against
`MaxConnsPerHost`, so `internal/tlsct` bounds physical sockets independently
with permits held until socket closure. When permits are exhausted, dialing
returns `tlsct.ErrConnectionCapacity` immediately:

- **Inference:** Returns HTTP 503 with `Retry-After: 1` (advisory backoff per
  [RFC 9110 §15.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.4)),
  retains authorization, and does not retry.
- **Attestation and collateral:** Fails without retry and without recording a
  negative-cache cooldown so the next request can proceed as soon as a socket
  closes.
- **Why not `StrictMaxConcurrentRequests`:** Go 1.26.0–1.27.1 exhibit a
  reservation-count deadlock in strict HTTP/2 mode (`reqHeaderMu` vs.
  `awaitOpenSlotForStreamLocked`). Non-strict mode plus explicit socket
  permits prevents that deadlock.

Default pool and concurrency settings (implementation bounds, not global
provider limits):

- 16 physical connections per dial address (10 idle per host, 90-second idle
  timeout; nominal 2,048 streams at 128 streams/connection).
- 5-minute TCP dial and TLS handshake limits (bounded earlier by caller
  deadlines).
- 16 concurrent shared verifications in `authorizationStore`. Inbound
  `max_conns` does not alter outbound limits.

Implementation: [common transport](../../internal/tlsct/pooled.go),
[physical socket limits](../../internal/tlsct/connection_budget.go),
[TLS clients](../../internal/tlsct/transport.go),
[pinned TLS checks](../../internal/tlsct/pinned.go),
[HTTPS proxy authentication](../../internal/tlsct/pinned_proxy.go), and
[pool management](../../internal/proxy/pinned_upstream.go).

## Request and response ownership

Proxy and standalone verification share request encryption, headers, framing,
caller deadlines, and session cleanup via
[`PrepareInference`](../../internal/provider/inference.go),
[`InferenceAttempt.Context`](../../internal/tlsct/inference_retry.go), and
[`(*e2ee.EncryptResult).Zero`](../../internal/e2ee/session.go). Every retry
creates a fresh encryption session, and encrypted requests keep `GetBody == nil`
to prevent transparent transport replay.

Each standalone probe that creates a `budgetedPool`-backed client
(`tlsct.NewSPKIPinnedProbeClient` or unpinned equivalent) retires its private
pool on completion or error so sockets close immediately even after HTTP/2
stream cancellation.

The attempt owner closes the original HTTP response body once and zeroes
ephemeral key material on every exit path. Decryption readers never replace the
owned body, parsers that consume bodies install any replacement body before
returning, and encrypted error responses are authenticated before inspection.
Never log inference content or keys (see [sensitive data](../sensitive_data.md)).

### Protocol completion and E2EE confirmation

- **EHBP (Tinfoil):** Requires one 32-byte hex `Ehbp-Response-Nonce` header on
  encrypted replies (non-2xx responses without it carry plaintext diagnostics
  only and never confirm E2EE). EOF is valid only at a frame boundary after at
  least one authenticated frame; empty bodies or partial headers fail closed.
- **SSE trailing-line scan (NEAR and EHBP):** Streaming relay, reassembly, and
  standalone probes share `e2ee.ScanSSE` and verify that only empty lines and
  comments within the 64 KiB budget follow `[DONE]` before releasing `[DONE]`
  or confirming E2EE.
- **NEAR chat completion:** Requires `[DONE]` (clean EOF alone fails, even with
  `finish_reason`). Provider error events fail processing even after valid
  chunks or before `[DONE]`, without invalidating valid authorization.
- **E2EE confirmation thresholds:** NEAR field-encryption endpoints (other than
  `score`), Venice `v1`, and Chutes streams must decrypt at least one response
  field or chunk to confirm E2EE; canonical ACI also requires passing receipt
  verification.
- **Explore isolation:** Explore uses the same endpoint handler, guards, and
  accounting, attaching a report only for local attestation refusals and
  requiring a valid JSON `choices[]` reply on HTTP 200 without leaking upstream
  error prose.

### Cleanup and capture ownership

Callers embedding `proxy.Server` must call `Server.Close` to cancel shared
verification and close all inference, attestation, discovery, and nonce-pool
clients. All transport wrappers forward `CloseIdleConnections`.

Because Go's `CloseIdleConnections` can miss an HTTP/2 socket added by a racing
dial, every budgeted pool tracks its sockets and on cleanup cancels dials,
waits for permit release, and closes every socket (used only after the pool's
last request or at shutdown).

The [attestation client factory](../../internal/config/attestation_client.go)
shares one socket budget across server attesters and nested collateral clients
(including AMD KDS), while NearDirect endpoint discovery uses a separate
metadata client and budget.

Standalone `--capture` retains initial discovery responses and the final
attestation attempt (replacing earlier key-rejected attempts), plus recorded
transport error text so replay reproduces live factor details. Capture takes
synchronized snapshots so detached discovery cannot race with collection.

## Current provider coverage

All providers run through the shared `authorizationStore` and
`handleAuthorizedEndpoint` inference path:

| Providers | Channel binding | Authorization and inference path |
| --- | --- | --- |
| NEAR direct | Attested TLS SPKI and NEAR E2EE | Immutable route, atomic authorization, shared pinned HTTP/2 pool |
| NEAR cloud | Attested gateway TLS SPKI and model E2EE key | Immutable gateway route, atomic authorization, shared pinned HTTP/2 pool |
| Phala Cloud | Attested gateway TLS SPKI, ACI/1 keyset `not_after`, E2EE v2.1 or v2 | Immutable gateway route, canonical ACI/1 verification, atomic authorization, shared pinned pool |
| Tinfoil Cloud (and disabled Direct) | Attested TLS SPKI and EHBP key | Immutable route, atomic authorization, shared pinned HTTP/2 pool |
| Venice (`e2ee = true` or `false`) | Attested v1 or sealed `near-v4` key (no TLS pin) | Atomic authorization (1-hour TTL or earlier ACI `not_after`), shared pooled TLS client |
| Chutes (`e2ee = true` or `false`) | ML-KEM-768 key and single-use nonce pool (no TLS pin) | Atomic authorization (1-hour TTL), leader material handoff and `inferMaterialPool` failover, shared pooled TLS client |
| NanoGPT (`e2ee = true` or `false`) | Attested dstack/ACI key (no TLS pin) | Atomic authorization (1-hour TTL or earlier ACI `not_after`) with `StickyE2EEFailure`, shared pooled TLS client |

The TLS handshake authenticates pinned SPKIs before transmission; response
handling does not repeat the check. Update this guide and
[transport tests](testing.md) in the same change as any transport behavior edit.

### Fresh NearDirect attestation pools

Each full NearDirect evidence fetch owns an independent pool and closes it
after retrieval. All attestation pools (including nested collateral transports)
share one server-owned budget of 16 sockets per dial address: long-lived pooled
clients may hold at most 15 (`MaxConnsPerHost: 15`), reserving 1 slot for fresh
fetches (`MaxConnsPerHost: 16`). Metadata and inference keep separate budgets.

When other pools exhaust the shared budget, local capacity exhaustion fails
without publishing authorization, starting a negative-cache cooldown, flushing
pools, or triggering inference replay. HTTPS proxy connections count against
the dialed proxy address.

## Inference diagnostics

All inference diagnostics and debug logs follow the repository-wide logging
contract in [sensitive data and loggable metadata](../sensitive_data.md).

### Shared authorization and connection diagnostics

Every provider served by `handleAuthorizedEndpoint` inherits these diagnostics
without provider-specific logging code (whether using HTTP/2 or HTTP/1.1).
Loggers belong to each `authorizationStore` so tests isolate handlers cleanly.

- **Cache and publication events:** Initial lookups emit `DEBUG`
  `authorization_cache_hit`; misses emit shared-verification start and join
  events (`authorization_verification_shared`). Fresh publication emits `INFO`
  with provider, model, authority, publication time, generation, and (for
  pinned routes) the accepted SPKI fingerprint.
- **Failure and completion events:** Warnings and completion records include
  authority, generation used, publication time, and whether the generation was
  removed or recorded a cooldown (SPKI mismatches also include SNI and
  expected and observed SPKIs). Caller cancellation emits `INFO` with
  `status=canceled` and `cancellation_source=caller` (without a duplicate
  warning) only when cancellation is the sole cause; independent errors or
  internal deadlines stay `WARN` while keeping `cancellation_source`.
- **Connection tracing:** Uses standard `net/http/httptrace` snapshots without
  wrapping sockets (`remote_addr` names the proxy socket when using a forward
  proxy, and is absent if handshaking fails before assignment).

| Diagnostic field | Meaning and edge cases |
| --- | --- |
| `failure_phase` | Phase at failure: `authorization`, `connection_acquire`, `tls_handshake`, `response_headers` (confirmed HTTP/2 only), `request_write_or_response_headers` (HTTP/1.1 or unknown), or body processing. |
| `connection_acquire`, `tls_handshake`, `response_header_wait` | Non-additive phase timings. `tls_handshake` counts elapsed time with at least one active origin handshake (including speculative dials, excluding outer HTTPS proxy handshake). `response_header_wait` runs from successful `WroteRequest` to response headers and is omitted on early HTTP/2 write aborts. |
| `upstream_protocol` | `HTTP/2.0` or `HTTP/1.1` from the assigned connection or response (not speculative handshakes). |
| `inference_attempts`, `inference_timeout_budget` | Total attempts and remaining time budget at logical request creation (bounded by upstream timeout and caller deadline). |
| `upstream_status_code`, `retry_reason` | Received HTTP status (including non-200 bodies copied with errors) and scheduled retry cause with prior attempt timings. |
| `response_body_bytes_read`, `response_body_read_failed`, `response_last_read_ago` | Relay input bytes after outer decryption, read failure flag (preserved even if error writing fails), and time since last read; reported on non-200 bodies too. |
| `stream_elapsed`, `stream_chunks_processed`, `stream_end_marker_seen`, `stream_last_chunk_ago` | Stream progress and `[DONE]` observation (does not prove client receipt or final completion validation). |
| `downstream_headers_committed`, `downstream_bytes_written`, `response_io_failure` | Downstream commit state before handler error replies, bytes written on failures (omitted on success), and classification of body read versus downstream write or flush errors. The first downstream write or flush error blocks success and E2EE confirmation without invalidating valid authorization. |

The SSE scanner and non-streaming reassembly return errors to the handler
without emitting duplicate `ERROR` logs.

Regression coverage: [downstream flush failures](../../internal/proxy/response_flush_test.go),
[SPKI rejection](../../internal/tlsct/pinned_test.go),
[failed-handshake diagnostics](../../internal/tlsct/connection_diagnostics_test.go),
[proxy peer attribution](../../internal/tlsct/pinned_proxy_test.go),
[cancellation classification](../../internal/proxy/authorized_logging_test.go),
[emitted inference diagnostics](../../internal/proxy/authorized_diagnostic_logging_test.go),
[stream cancellation and authentication](../../internal/proxy/authorized_failure_test.go),
[connection waiting](../../internal/proxy/authorization_wait_test.go), and
[header waiting and reuse](../../internal/tlsct/inference_timing_test.go).
