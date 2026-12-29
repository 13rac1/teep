# HTTP and TLS transport

This reference defines the transport requirements for provider implementations
and changes to shared HTTP clients. Read it with the security rules in
[AGENTS.md](../../AGENTS.md) and the
[attestation architecture](../../README_ADVANCED.md).

- [Retry contracts](retries.md): when the client may repeat an inference request.
- [Redirect policy](redirects.md): outbound clients and response handling.
- [Transport testing](testing.md): provider migrations and Go upgrades.
- [Sensitive data and loggable metadata](../sensitive_data.md): repository-wide
  logging rules and the allowed metadata list.
- [Provider architecture](../providers/README.md): `registry.New` capability
  fields, `teeplint` checks, and per-provider docs.

## Reuse goals

Reducing attestation overhead is a main goal of HTTP/2 support and the shared
authorization store. Reuse valid attestation results across requests and
preserve authenticated connections so concurrent clients can share them.
HTTP/2 multiplexing reduces connection setup and repeated TLS, certificate,
and CT checks. Authorization caching avoids repeated full attestation;
HTTP/2 alone does not change when attestation is required. Per-request
authorization checks and encryption remain required.

Connection lifetime and authorization lifetime are independent. One valid
authorization can cover multiple connections. A preserved connection can
serve successive authorizations when its attested transport identity remains
the same. Neither form of reuse requires new attestation while the authorized identity and required keys remain usable.

## Shared requirements

Every inference request must use a currently valid attestation for its
provider, model or route, cryptographic identity, and key epoch. On a cache
miss, the request handler must start or join verification. Failed enforced
factors block transmission. The existing explicit policy controls remain the
only exceptions; a transport change must not introduce an additional
exception.

Every inference TLS handshake requires TLS 1.3, system WebPKI validation, and
Certificate Transparency (CT) validation before the client sends request
bytes. For TLS-SPKI binding, the client must also compare the peer's SPKI with
the attested fingerprint during the handshake. A comparison after receiving
the response is too late to protect request data. SPKI comparisons use
constant-time operations. TLS-SPKI pools disable session resumption to ensure
that each handshake checks the attested peer identity. Elsewhere, TLS session
resumption must not bypass attestation-bound identity checks. When a provider
uses both TLS-SPKI and E2EE mechanisms, apply both requirements.

CT verification obtains log public keys from Google's
[all-logs list](https://www.gstatic.com/ct/log_list/v3/all_logs_list.json),
cached in memory for 24 hours. If the list request returns an HTTP status
other than 200, teep rejects the response. The error includes the numeric
status and omits the reason phrase and response body. In `--offline` mode,
CT stays enforced across all providers using the embedded
`all_logs_list.json` snapshot in `internal/tlsct/` without making external
network requests for the log list (offline mode does not reflect CT logs
added or retired after the compiled snapshot until `teep` is updated).

SCT log IDs can identify either RFC 6962 logs
or Static CT API logs (`tiled_logs`). Both use SCT signature verification;
an unknown log ID or invalid signature does not authenticate an SCT. The list
holds every known log, so an SCT counts only when its log is a production log
(no `log_type`, or `prod`) and is `usable` or `qualified`, or `readonly` with
the SCT issued before the log became read-only. A `test` or `monitoring_only`
log does not count.
A log that is `retired`, pending or rejected, or that has no state, does not
count. When the log has a `temporal_interval`, the interval must have a start
and an end, and the certificate must expire inside it. An SCT dated more than
a day before the certificate's `NotBefore`, or more than an hour in the future,
does not count. A log ID that the list
holds more than once, that is not the hash of its key, or whose entry sets more
than one state does not count. The list holds each log's current state only,
so an SCT of a log that is rejected now does not count, whenever it was issued.

teep requires one SCT. Chrome and Apple count an SCT of a retired log only when
it is embedded in the certificate, was issued before the retirement, and comes
with an SCT of a log that is not retired: see the "Embedded SCTs" criteria of
the [Chrome CT policy](https://github.com/GoogleChrome/CertificateTransparency/blob/19802ffd7e4df1ddedc1380f7cd8de8d64ad150e/ct_policy.md),
the `Retired` state in Chrome's
[log states](https://github.com/GoogleChrome/CertificateTransparency/blob/3f9ff4c52ad71163d7f030589d220f4202f281cb/log_states.md),
the [Apple CT policy](https://github.com/apple/apple-root-program/blob/405544f55e81f3634fa3d2f45af889e2cee636f9/ct/ct-policy.md)
and the `Retired` state of the
[Apple CT log program](https://github.com/apple/apple-root-program/blob/4843bf0cb66df49ead24068577682147f56bc997/ct/ct-log-program.md).
With one SCT, no SCT of a retired log can meet that rule.

For E2EE routes, every logical request must acquire a valid authorization that
binds the backend encryption key through attestation, including requests that
reuse relay TLS connections. A cached authorization satisfies this requirement;
the request does not need to perform full attestation again while it is valid.
Relay connection reuse does not extend the lifetime of a backend
authorization. NEAR cloud also attests its gateway: the gateway SPKI
identifies the TLS peer; the model backend fingerprint is separate evidence.

Direct AMD KDS collateral fetches to `kdsintf.amd.com` are the sole TLS 1.2
without CT exception in `internal/tlsct` (`NewTLS12FallbackTransport`), because
AMD KDS does not support TLS 1.3; all other outbound hosts require TLS 1.3 and
CT. Tinfoil SEV-SNP collateral uses embedded AMD signing chains and a VCEK
proxy that uses the shared TLS 1.3 and CT client with HTTP/2 negotiation and
does not use the `kdsintf.amd.com` exception. See
[Tinfoil certificate retrieval](../providers/tinfoil/tinfoil_support.md#amd-certificate-retrieval).

## Routes and authorizations

Resolve an immutable request route before verification or encryption. Do not
change a shared provider's endpoint while another request can use it.
Discovery must reject ambiguous model mappings. Authorization identity
includes provider, model, and route authority. Tinfoil cloud is the exception:
its evidence authenticates a model-independent router, so models share one
provider-and-authority authorization generation. Transport identity includes
the canonical HTTPS authority and attested SPKI.

Discovery refreshes share bounded work. Tinfoil refresh callers recheck whether a
fresh mapping was published before starting another refresh. A failed required
refresh does not authorize use of a stale mapping.

NearDirect selects one indexed authority per model for the provider lifetime.
Its five-minute metadata cache is used only for initial selections. Established
routes, re-attestation, authorization eviction, and report reads perform no
recurring discovery. A backend failure cannot invalidate other model selections.
See the [NEAR route contract](../providers/near/near_attestation.md#neardirect-backend-selection).

The shared authorization store publishes the report, authenticated encryption
key, and transport identity together. Fully verify an uncached authorization.
Reuse it while its attested identity and required encryption keys remain usable,
until explicit invalidation, eviction, or process exit. Evidence expiration alone
does not trigger renewal. Do not maintain independent pin or key caches with
different lifetimes. This policy applies to TLS-binding providers in both normal
and `--offline` operation.

Phala Cloud uses the authorization store: the canonical ACI/1 report binds
the TLS key of the base URL host, and its pool is keyed by that key. An ACI/1
workload keyset `not_after` is the lifetime of its keys, not an expiry of the
evidence: send no new request under the keyset from its `not_after` on, and
verify again for the next request. Each
request also uses a fresh E2EE v2 session to the authorized gateway key and
pins the attested sessions that the authorization verified; a refusal of
the pinned sessions (`session_not_accepted`) ends the generation.
A successful response with a missing, repeated or different `X-ACI-Keyset-Digest`
fails before it is relayed and ends the authorization generation: a
response of another keyset has a receipt that teep cannot verify. Every
successful response must have a receipt that verifies. See the
[Phala Cloud provider document](../providers/phalacloud/phalacloud_support.md).

The ACI receipt GET uses the response identifier for lookup and comparison.
Transport and replay logs omit the private path and any error that can
repeat it. Receipt diagnostics retain HTTP status and failure category.
The caller can distinguish origin trust failures, capacity errors,
cancellation and deadlines. Replay reports give the recorded receipt
outcome without repeating captured diagnostic text. Reports and logs
give the count of unknown members without their names. Treat local synthetic
captures as private because replay requires the original URL and response.
See [sensitive data](../sensitive_data.md).

Venice, Chutes, and NanoGPT do not use the authorization store.
They keep a separate report cache and signing-key cache, each with an
expiration time. On a report cache miss, concurrent requests for the same
provider and model join one verification. As in the store, the server owns
the verification context and the 2-minute time limit, and a separate limit of
16 in-flight verifications rejects an attempt past the limit with HTTP 503.
Before it publishes, the verification rechecks verified NRAS time eligibility
and the invalidation epoch, under the same lock that an E2EE decryption failure
uses. If a check fails, it does not publish and its waiting requests fail.
The verification fills the signing-key cache when the report passes
enforcement, and then fills the report cache. Each waiting request then
enforces the shared report as after a cache hit.
Only one waiting request receives the raw attestation for E2EE key exchange,
because it can contain a single-use nonce. The Explore attestation endpoint
does not write the report cache.
For an E2EE request, a cached report without its signing key is a cache miss.
The request starts or joins the verification and uses only the signing key
that the verification publishes. If the Chutes nonce pool fails or returns a
key that is not the cached key, the request deletes that cached key and does
the same. It deletes the key only if the publication that it read the key with
is still current, so it does not delete the key of a later publication, also
when that key has the same bytes. A Chutes request that waited for the verification and did not receive
its instance and nonce fails that attempt, and the Chutes retry takes them from
the nonce pool with the published key. A request uses the instance and nonce of
the verification only while that verification's publication is current; if a
replacement published in the meantime, also with the same key bytes, the
request does not use them under the replacement's publication. Only the verification writes the
signing-key cache, and only for a report that passes enforcement and whose
REPORTDATA binding passed, also when `allow_fail` excuses the binding factor. A
request reads the signing key, the current report and its publication number
together under the lock that the verification publishes under, and fails if
that report does not pass enforcement or its REPORTDATA binding did not pass.
The request outcome (E2EE failure or success) applies to the publication of
the key that the request used, not to the report that the request enforced
before a later verification published.

An E2EE decryption failure deletes both cache entries and, except for Chutes,
records the failure. A verification that started before the failure does not
publish its result, its waiting requests fail, and the next request starts a
new verification. A failure can also end a publication after the verification
published it and before a waiting request resumes. That request does not use
the ended publication or its raw attestation: it starts or joins one new
verification, and fails if that publication also ends before it resumes. A passing verification that started after the failure
clears it for all of its waiting requests. A request that finds the failure
still recorded fails with HTTP 503 and deletes the cache entries only if they
hold the publication of the report that the request used. That deletion also
ends the publication, so a later decryption failure on it does not change the
invalidation epoch.
The report cache path uses two numbers for each provider and model. The
invalidation epoch counts E2EE decryption failures that invalidated the cache.
A verification publishes only if the epoch has not changed since it started.
The publication number identifies one published report: each publication gets
a new number, also when a report expires at its TTL and a new verification
publishes under the same epoch. A request outcome changes only the publication
that the request used. A decryption failure on a publication that a later
publication or an invalidation replaced logs a warning and keeps the current
report, its signing key, and any verification in progress, also when the
cache is empty. A decryption failure on a report that expired without a
replacement still invalidates. A successful E2EE round trip records the
`e2ee_usable` result in a copy of the cached report only if the cache still
holds that publication. The copy keeps the publication number and the fetch
time, so the success does not extend the report's lifetime. A NEAR request
that the caller cancels also records it when the cancellation is its only
failure and teep decrypted at least one response field of it. The field is
encrypted to the request's key and read over the attested TLS connection,
which is the same evidence as a complete response. The request keeps
`status=canceled`. Other providers record it only after a complete response;
for ACI/1 E2EE v2 that includes the receipt check.

Fresh client nonce binding and all enforced verification factors remain admission
requirements. TDX uses the pinned upstream `github.com/google/go-tdx-guest` module.
TDX, SEV-SNP, and NVIDIA certificate verification retain their supported admission
checks, including certificate and online collateral validity. These dates do not
become cached authorization deadlines. The SEV retrieval path supplies VCEK
evidence only; missing VLEK material or a trusted ASVK fails closed.

Online NRAS JWT verification requires a valid signature and expiration claim,
with 10 seconds of clock skew for applicable time claims. Recheck successfully
verified NRAS time eligibility immediately before initial authorization
publication. Discard this transient admission metadata after publication; cache
hits and E2EE report promotion do not recheck it. Diagnostic expiration fields
retain the signed `exp`. Offline mode skips online verification under its existing
factor policy; it does not substitute a local TTL for those checks.

Concurrent requests for the same authorization join shared verification.
Tinfoil cloud shares verification, negative caching, and conditional
invalidation across models on the same router. Returned reports name the
requested model; successful E2EE outcomes remain specific to that model.
The store retains at most 1,000 model report views per router. Evicting a view
discards its diagnostic E2EE outcome without discarding router authorization
or triggering attestation.

The server owns the context for shared verification and limits its duration.
Cancellation of one waiting client does not cancel work needed by other
clients. Recheck NRAS admission time eligibility and invalidation before initial
publication. A verification whose context ended at its time limit or at server
shutdown does not publish, also when it completed before the end. A stale
request may remove or update only the generation it used, never a replacement
published by another request. Tinfoil trusted-root metadata and target
downloads inherit the verification context, including response body reads.
A panic in a shared verification fails its waiting requests with an error and
a warning; it does not end the process.

The caller deadline limits each inference attempt.
This bound also applies while waiting for a connection, processing buffered
response data, and writing to the client. Response writers must support
`SetWriteDeadline`, either directly or through an `Unwrap` method that exposes
the HTTP server writer. A response that reaches its deadline cannot promote
the authorization report to E2EE success. Eviction prevents later acquisition
of the evicted authorization. Retire
only pools whose trust depends on the affected identity. Client cancellation
and ordinary I/O errors do not invalidate shared authorization; origin or
response authentication failures do. See
[the decision table](retries.md#retry-and-invalidation-decisions).

Implementation: [routes](../../internal/provider/route.go),
[authorization store](../../internal/proxy/authorization.go),
[route verification](../../internal/proxy/authorized_route.go), and
[transport identity](../../internal/tlsct/identity.go).

### Cached report selection

Report reads do not change authorization recency or the set of models observed
during inference.

`GET /v1/tee/report` requires `provider` and `model`. For a TLS-bound provider,
add `authority` with a host and optional port to select that exact cached
scope, for example `authority=backend.example:8443`. This lookup performs no
discovery or attestation and returns 404 when the authorization is absent,
evicted, or invalidated. Each parameter accepts one value; URLs, paths, and
credentials are invalid authority values.

Without `authority`, the proxy resolves the default route. Tinfoil direct
inference can select another backend from `prompt_cache_key`; use that
request's resolved authority to retrieve its report. The default lookup does
not identify which backend a previous sticky request selected.

### Response completion

Non-streaming HTTP 200 responses accept at most 10 MiB. NEAR chat reassembly
also bounds the encrypted SSE input to 32 MiB, including comments and framing.
This bounds accumulated content and tool arguments before final JSON encoding.
The relay reads one extra byte to distinguish an exact-limit response from truncation at the limit,
and fails
before reporting success if the response exceeds the bound or a required
frame cannot be authenticated. Oversize alone does not invalidate shared
authorization. Fully decrypted EHBP responses retain the upstream media type,
including audio responses.

### When full attestation repeats

For a stable provider, model, and authority, concurrent clients share a cached
authorization within one proxy server. Tinfoil cloud also shares it across
models on the same router authority. After the initial verification,
successful requests do not renew its lifetime or require full attestation.

Avoid full attestation when an existing authorization still covers the request.
At capacity, the cache evicts the least recently used authorization. Cache age
and evidence expiration do not cause eviction or background refresh.
Attestation or key cache eviction prevents subsequent acquisition of the
evicted authorization; attempts that already acquired authorization may
continue within their caller deadlines without cancelling other HTTP/2 streams.
Rotate only connection pools whose trust depends on the affected epoch.

| Event | Effect on attestation reuse |
|---|---|
| Previously verified evidence expires | Retain authorization. Certificate, collateral, and NRAS JWT expiration alone do not cause renewal, including after all connections close. |
| Routing selects an authority without a cached authorization | Full verification is required for that authority. A single model can use multiple authorities; Tinfoil direct can select different backends for different `prompt_cache_key` values. Discovery refresh with the same authority does not force renewal. |
| An origin TLS trust failure, recognized encryption-key rejection, or response authentication failure invalidates authorization | A subsequent attempt requires full verification. Invalidation applies only to the generation used by the failed request; retry eligibility follows the [retry contract](retries.md#retry-and-invalidation-decisions). |
| An HTTPS forward-proxy handshake fails | Fail the request without retry and retain origin authorization. No origin handshake occurred, so full origin attestation cannot repair the proxy failure. |
| Authorization is evicted, or a new proxy server starts | Full verification is required on a cache miss. Authorization caches are not shared across server instances. |
| Shared verification fails | After eligible collateral retries finish, a terminal verification failure can start the negative-cache delay. Intermediate retrieval failures must not start that delay. Cancellation of shared verification and local capacity errors do not create negative entries. |

Opening another connection for concurrency, reconnecting after idle timeout
or server closure, and closing or evicting a connection pool do not themselves
require full attestation. Each new TLS connection must pass the handshake
checks against the currently authorized identity. Ordinary network errors,
client cancellation, and local connection-capacity rejection retain valid
authorization. See the retry contract for error classification.

The upstream attempt does not run on the client's request context. It has
teep's own deadline, and the caller's deadline when the caller sets one;
teep serve sets none on an incoming request. The end of the client's
request before any content reached it cancels the attempt, as before. A
Phala Cloud stream that the client leaves after content reached it is read
to its end within a drain bound (2 minutes and 16 MiB from the client's
end), and its receipt is checked. After a Phala Cloud stream fails for a
reason that is not the client's, teep claims the attempt for a bounded read
of the rest of the stream before it checks the receipt, and a client that
leaves after that claim does not stop the read. Other providers' streams
are not read to their end.

### Approval withdrawal

Cached authorization records approval at admission. Later vendor revocation or
expiration does not withdraw that approval automatically. A provider retaining
its keys, or an attacker holding those keys, can retain the old approval subject
to the remaining TLS and encryption checks. External supply-chain audits do not
by themselves invalidate running instances.

Maintainers publish an advisory when approval must be withdrawn. Operators,
package managers, or a future TEE Proof updater must deliver the corrected package or
policy and restart every affected instance. Restart clears cached authorizations;
the updated admission policy must reject the withdrawn state. Restart alone can
approve the same state again. Instances that do not receive the update and restart
can retain approval indefinitely. Teep currently has no advisory feed, updater,
live policy reload, or administrative authorization-withdrawal API.

## Connection reuse and resource limits

Prefer HTTP/2 multiplexing. HTTP/1.1 peers may reuse connections sequentially
under the same trust constraints. `Connection: close` is a last-resort HTTP/1.1
boundary mechanism, never a per-request default; HTTP/2 forbids the header.
Closing one response stream must not terminate other requests on its connection.

Key any TLS connection pools by provider, authority, and applicable attestation
scope. The pool registry selects pinned pools by provider, authority, and attested
SPKI. Models may share a pool only when that transport identity is the same;
each request still needs its own applicable authorization. A pool identified
only by hostname cannot distinguish attestation epochs. Keep mutable TLS
configuration separate for each provider.

Use the common transport and client constructors. The client constructors
install TLS, CT, and redirect policy; `NewPooledTransport` alone is not a
fully authenticated client. Environment proxy selection (`HTTPS_PROXY` and
`NO_PROXY`) remains enabled. A pinned client selects the proxy once for its
attested origin. For HTTPS proxies, a separate TLS configuration authenticates
the proxy with TLS 1.3, system WebPKI, and CT before CONNECT is sent. Go then
performs CONNECT and the origin TLS handshake, including the attested SPKI
check. Each TLS handshake has its own setup budget. Origin HTTP/2 pooling and
physical socket limits also apply through a proxy.

An outer proxy handshake failure retains origin authorization. Origin TLS
trust failures still conditionally invalidate the generation used by the
request. Neither failure permits inference replay.

The common transport separately bounds physical sockets because Go's HTTP/2
accounting can stop counting a live connection against `MaxConnsPerHost` when
the connection reaches its stream limit. Each socket holds its permit until
close. This is a resource bound, separate from authorization and stream
concurrency. A dial that cannot acquire a socket permit returns
`tlsct.ErrConnectionCapacity` immediately. Inference reports HTTP 503 with `Retry-After: 1`, retains
its authorization, and does not retry. Attestation clients also return this
local capacity error without retry. When an attestation fetch or a collateral
request exhausts socket capacity and prevents authorization, acquisition
preserves that error and returns the
same 503/backoff response without negative caching it. Intel PCS and AMD KDS
getters use the shared client's retry policy; they do not add another retry
loop. Online verification preserves fetch error causes that the certificate
libraries otherwise convert to text. Explicit factor
allowances and force mode retain their enforcement semantics. A later request
can attempt full verification as soon as capacity is available. Existing streams continue;
subsequent requests can reuse their connections when stream capacity becomes
available.
The one-second delay is backoff advice, not a prediction of available capacity.
Clients should respect it and use increasing delays with jitter for repeated
overload responses. [HTTP 503](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.4)
describes shared service capacity; [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)
would describe a client rate limit, which this transport does not impose.
HTTP/1.1 requests can still wait in Go's connection queue under their deadlines.

Do not enable `http.HTTP2Config.StrictMaxConcurrentRequests` as a substitute
for this overload handling. A local regression reproduced a reservation-count
deadlock in Go 1.26.0, 1.26.8, 1.27.0, and 1.27.1. In strict mode, queued
requests reserve a connection. The first waiter holds `reqHeaderMu` while
`awaitOpenSlotForStreamLocked` counts the other reservations as occupied
streams. Those requests cannot advance past that lock to release their
reservations, even after active streams finish. Non-strict mode permits
connection expansion; rejecting exhausted socket permits avoids a second wait
that stream completion cannot release. No Go or HTTP/2 dependency patch is
required. Reassess strict mode only with regression coverage for queued
requests resuming after active streams finish.

Each pool currently permits 16 physical connections per dial address and 10
idle connections per host. The idle timeout is 90 seconds. TCP dialing and TLS
handshakes each have a separate five-minute time limit. The authorization store
and the report cache each admit 16 concurrent shared verifications. These values
are implementation settings, not cryptographic guarantees or a global provider
connection limit.
Earlier caller deadlines still apply. Change limits with the
corresponding concurrency tests. If a peer advertises 128 streams per connection,
16 connections provide a nominal 2,048 simultaneous streams per pool. This is
not an admission guarantee: retiring sockets, pending dials, and peer settings
can cause exhaustion earlier. Models sharing a pool share its capacity.
The inbound `max_conns` setting does not change these outbound limits.

Implementation: [common transport](../../internal/tlsct/pooled.go),
[physical socket limits](../../internal/tlsct/connection_budget.go),
[TLS clients](../../internal/tlsct/transport.go),
[pinned TLS checks](../../internal/tlsct/pinned.go),
[HTTPS proxy authentication](../../internal/tlsct/pinned_proxy.go), and
[pool management](../../internal/proxy/pinned_upstream.go).

## Request and response ownership

Proxy and standalone verification share request encryption, headers, framing,
caller deadlines, and session cleanup. Use
[`PrepareInference`](../../internal/provider/inference.go),
[`InferenceAttempt.Context`](../../internal/tlsct/inference_retry.go), and
[`ZeroSessions`](../../internal/e2ee/session.go) for each provider. Each retry
creates a fresh encryption session. Encrypted inference requests have
`GetBody == nil` to prevent transparent transport replay. This includes
report-cache POSTs and standalone probes. Each probe that creates a client
retires its private pool after response cleanup or a send error. This closes
sockets even when a canceled HTTP/2 stream still holds one. The probe does
not request connection closure on the HTTP stream.

The attempt owner closes the original HTTP response body exactly once and
clears ephemeral session material on every exit path. A decryption reader has
its own cleanup; it must not replace the owned HTTP body. A parser that
consumes and closes a response body must install the replacement body before
returning, including on errors. Authenticate encrypted error responses before
interpreting their content. Never log inference content or encryption keys;
[sensitive data and loggable metadata](../sensitive_data.md) defines inference
content and lists the only protocol metadata that may be logged.

The proxy and standalone verifier require exactly one `Ehbp-Response-Nonce`
header on encrypted EHBP responses. The EHBP decoder checks the 32-byte hex nonce
before it reads the body. Capture can buffer the wire body first.
Only a non-2xx response without the header can carry
a plaintext diagnostic. It cannot establish E2EE success.

EHBP response EOF is valid only at a frame boundary after at least one
authenticated frame. Empty encrypted responses and partial frame headers fail
the request and cannot promote E2EE success. Transport read failures retain
authorization, including during NEAR non-streaming response reassembly;
cryptographic failures conditionally invalidate the generation used.
An SSE `[DONE]` marker does not establish EHBP frame completion. Streaming
relay, SSE reassembly, and standalone NEAR and EHBP verification read the remaining
stream through the same scanner before accepting completion. Only bounded
empty lines and comments may follow `[DONE]`. The 64 KiB budget counts each
scanned line plus two bytes for its possible CRLF terminator. This conservative
accounting also applies to LF, CR, and unterminated lines.
Trailing data, partial frames, authentication failures, and read failures
fail the request. The relay does not send `[DONE]` or promote E2EE success
until completion succeeds. The caller deadline also bounds this final read;
admission evidence timestamps do not limit an authorized response.

NEAR chat SSE requires `[DONE]`; clean HTTP EOF alone does not indicate a
complete response, even when a choice supplied `finish_reason`. A completed
response may omit `finish_reason`; non-stream reassembly retains its `stop`
default and preserves explicit reasons such as `length` and `tool_calls`.
Provider error events fail response processing even if valid encrypted content
preceded them and `[DONE]` follows them. Reassembly must not drop the error and
return a successful partial response. These protocol and provider failures do
not authorize replay or invalidate attestation; the next request can reuse the
same valid authorization. This NEAR marker requirement does not add a marker
requirement to EHBP or other protocols.

Metrics and reports must describe the route and authorization the request
used. Explore uses the same endpoint handler for request normalization, guards,
request counters, and active request gauges. Explore reports the E2EE outcome
of the request even if the cache evicts or replaces its report during inference.
For NEAR field-encryption endpoints other than score (whose response field is
plaintext), a successful relay must decrypt at least one response field to
confirm E2EE; a role-only or empty reply cannot confirm it. For Venice chat, a
successful relay must also decrypt at least one response field; because Venice
is not TLS-bound and `DecryptVenice` uses a sender key carried in the
ciphertext, a decrypted field shows a reply encrypted to the request's key, not
proof that the TEE produced it.
For ACI/1 E2EE v2, Explore reports active encryption only when the relay
decrypted a response field and all required receipt checks passed.
Accumulate phase durations across
attempts and include the resolved authority in model metrics. Do not perform another discovery or authorization
lookup solely to label the completed request.

Callers that embed the proxy in another HTTP server must call `Server.Close`
to cancel shared verification, close idle inference connections, and close all
attestation, model discovery, endpoint discovery, and nonce-fetch connections.
Provider components forward cleanup to their owned clients and resolvers,
including wrapped model listers. Active inference streams may finish under
their existing deadlines. Active attestation and discovery fetches end.
Configure injected clients before concurrent use or cleanup.

Transport wrappers, including retry and capture wrappers, must forward
`CloseIdleConnections` to their underlying pools so client cleanup remains
effective. Standalone verification closes clients it creates; callers retain
ownership of injected clients. Sigstore verification uses the server's shared
attestation client.

The [attestation client factory](../../internal/config/attestation_client.go)
creates independent connection pools with one explicitly supplied socket budget.
Server attesters and collateral clients share this budget, including each
client's nested AMD KDS transport. Closing a client releases only its own
physical sockets. The server reserves one of the 16 slots from long-lived
pools for fresh NearDirect fetches; see [fresh pool admission](#fresh-neardirect-attestation-pools).

Go's `CloseIdleConnections` does not close an HTTP/2 connection that a dial
adds to the pool after cleanup ran. That connection would keep its socket
permit until the idle timeout. Each pool on a socket budget therefore records
its sockets. Its cleanup cancels every dial of the pool, waits until the dials
return, and closes every socket of the pool, so the pool holds no permit when
cleanup returns. Cleanup also closes the sockets of active requests, and the
pool is not usable after cleanup. Owners call it only after their last request
or at process shutdown, never to rotate the connections of a busy shared pool.

NEAR direct endpoint discovery has a separate metadata client and socket budget.
`SetClientFactory` supplies an owned pool for each full fetch; `SetMetadataClient` assigns
metadata transport. Standalone verification owns both default clients, records
both pools, and accepts explicit injection of each for replay. Each recorder
retains cleanup forwarding to its underlying pool.

Standalone capture retains the original route-discovery responses and the
final attestation attempt, with its nonce and inference test outcome. A
retry after key rejection uses a new client nonce and replaces the recorded evidence;
it does not resolve the route again. Replay therefore cannot select evidence
from the rejected key's attempt, including collateral fetched at the same URL.
Capture self-check verifies the saved final report, including inference errors.
Capture records a request whose transport fails, such as a TLS certificate
error from an external service, with its method, URL, request body and error
text. Replay returns that recorded text for the matching request, so the
replayed factor detail is the live one. A client timeout replays without the
client's "(Client.Timeout exceeded ...)" suffix, because the client adds that
text outside the transport.
Capture collection takes synchronized snapshots of completed exchanges. A
canceled discovery caller can collect a partial capture while detached
discovery finishes; that operation must not race with capture collection.

## Current provider coverage

| Providers | Channel binding | Authorization and inference path |
| --- | --- | --- |
| NEAR direct | Attested TLS SPKI and NEAR request encryption | Immutable route, atomic authorization, shared pinned HTTP transport |
| NEAR cloud | Attested gateway TLS SPKI plus backend encryption key | Immutable gateway route, gateway and backend verification, atomic authorization, shared pinned HTTP transport |
| Phala Cloud | Attested gateway TLS SPKI, ACI/1 keyset `not_after`, and E2EE v2 | Immutable gateway route, canonical ACI/1 verification, atomic authorization, shared pinned HTTP transport |
| Tinfoil direct and cloud | Attested TLS SPKI and EHBP encryption key | Immutable route, atomic authorization, shared pinned HTTP transport |
| Other providers (Venice, Chutes, NanoGPT) | Provider-specific attestation and E2EE mechanisms | Existing generic verification and cache path; does not use the atomic authorization implementation above |

EHBP request and response handling belongs to the authorized inference path;
the generic path rejects streaming request encryption.

TLS-binding providers use the authorized inference path, which selects a pinned
pool from the acquired authorization's transport identity. The generic send
path serves providers without TLS binding and has no separate pin lookup or
TLS-binding invalidation path. The handshake authenticates the SPKI; response
handling does not repeat that check after transmission.

All providers must satisfy the shared requirements. For a provider migration,
identify its TLS peer, backend key, route scope, and admission checks first.
Reuse the shared implementation where those contracts apply. Add a
provider-specific behavior only with an explicit contract and regression
coverage. Update these documents and their linked tests in the same change as
any transport behavior change.

### Fresh NearDirect attestation pools

Each full NearDirect evidence fetch owns an independent pool and closes its idle
connections after retrieval. All attestation pools, including nested collateral
transports, share one server-owned per-address budget of 16 pending or open sockets.
Long-lived pooled clients can hold at most 15; fresh fetches use the remaining
aggregate capacity. Admission checks both limits atomically and releases permits
only on failed dials or physical connection closure. A fresh factory cannot
multiply the aggregate allowance. Metadata and inference have independent budgets.

Each transport's `MaxConnsPerHost` matches its admission view: 15 for
long-lived attestation pools, 16 for fresh fetches and unreserved clients.
The common constructor also configures nested collateral transports. Requests
can wait within their own transport for a connection, under their deadlines;
this does not add a shared-budget queue or enable strict HTTP/2 stream admission.

A collateral cache miss can still fail when other pools exhaust its shared
allowance, or HTTP/2 expansion requires another physical socket that cannot
be admitted. This local
capacity failure does not publish authorization, start a negative-cache delay,
flush another pool, or authorize inference replay. Later verification can succeed
after a pooled socket closes. HTTPS proxy connections count against their dialed
proxy address, including tunnels for different origin authorities.

## Inference diagnostics

All inference diagnostics and debug logs must follow the repository-wide
logging contract in [sensitive data and loggable metadata](../sensitive_data.md).

### Shared authorization and connection diagnostics

These diagnostics apply to the shared TLS-bound authorization handler
(`UsesTLSBinding`): NEAR Direct, NEAR Cloud, Phala Cloud, Tinfoil cloud, and
Tinfoil direct.
They apply with either HTTP/2 or HTTP/1.1. Other providers keep their existing
relay diagnostics. A provider migrated to this handler inherits the diagnostics
without provider-specific logging code. Authorization and inference diagnostic
loggers belong to each authorization store; tests inject separate handlers
before starting operations. Enabling HTTP/2 alone does not select
this handler; migration must satisfy its route, authorization, and TLS identity
contracts. See the [provider migration tests](testing.md).

Each initial authorization lookup emits a DEBUG record with
`authorization_cache_hit`. A miss can lead to shared verification or a blocking
error; it does not prove that this caller started verification.
DEBUG records identify when shared verification starts and when a caller receives
its result. `authorization_verification_shared` means multiple callers joined
the same singleflight operation, including callers that subsequently canceled.
It does not distinguish the initiating caller from later callers or establish
verification success. A cache hit does not emit these verification records.

Fresh authorization publication emits an INFO record with provider, model,
authority, accepted public SPKI fingerprint, publication time, and generation.
Inference failure warnings include the authority, generation used, and publication
time when authorization was acquired. Caller cancellation includes these fields
in the completion record. Successful completion also includes the authority,
generation used, and publication time, including the replacement used after a
retry. Origin trust failures also state whether that generation
was removed. SPKI mismatch warnings also include the TLS SNI and expected and
observed public SPKI fingerprints. A late failure can therefore be distinguished
from removal of the current generation. These records do not contain inference
content, credentials, or encryption secrets. Trust and retry decisions use typed
errors independently of these diagnostic fields. Model-key rejection and
response authentication failures also report generation removal; response
failures state whether this event recorded a cooldown. A late failure cannot
remove a replacement generation or renew its cooldown.

Connection diagnostics use standard HTTP tracing without replacing dialers or
wrapping sockets. `remote_addr` and `connection_reused` describe the last
assigned connection. A failed handshake before assignment has no peer address
available from this trace. There are no socket identifiers or dial candidates.
With a forward proxy, the address identifies the proxy socket, not the origin
or a backend behind a CONNECT tunnel.

Caller cancellation emits the INFO completion record with `status=canceled`
and `cancellation_source=caller`, without a duplicate failure warning. Internal
cancellation and expired deadlines remain warnings; the source distinguishes
the caller context from the upstream operation. An independent failure, including
invalid SSE completion, an empty stream, or an oversized response, remains a
warning when joined with cancellation or a deadline error. Downstream write and
flush errors also remain available when the caller cancels at the same time.
Joined cancellation and deadline errors retain `cancellation_source` even when
an independent failure takes precedence in the status and warning.
Cancellation alone must explain the failure to suppress its warning.
Cancellation retains the existing authorization and retry behavior. Allowed
factor failures still produce warnings on fresh verification.

Failed and canceled inference completion records include `failure_phase` and
available `connection_acquire`, `tls_handshake`, `response_header_wait`, and
`upstream_protocol` fields. Failures before authorization is acquired use
`failure_phase=authorization`. Connection acquisition includes dialing and TLS;
these durations overlap and must not be summed. `response_header_wait` starts
at Go's successful `WroteRequest` callback and stops when response headers arrive.
It is omitted when no successful write callback has been observed, including
when an early HTTP/2 rejection aborts the request body write.
For HTTP/1.1, this callback can run before the final transport buffer flush, so
the interval can include a blocked or failed request write. Before response
headers arrive, the phase after this callback is `response_headers` only for
confirmed HTTP/2 connections. HTTP/1.1 and unknown protocols use
`request_write_or_response_headers` because tracing cannot distinguish the two.
A body-processing failure does not extend the recorded header wait. TLS time
measures elapsed time with at least one active origin handshake reported by
net/http for the application attempt, including speculative dials and
transport-internal retries. Overlapping handshakes count once; this is not the
sum of individual handshake durations. It does not measure
an HTTPS forward proxy's outer handshake separately. A reused connection needs
no handshake, but a speculative dial can still contribute TLS time. After a
repeated connection acquisition, pending establishment is reported as
`connection_acquire`: late TLS callbacks cannot reliably identify which
acquisition they describe. Protocol comes from the assigned connection or
response, not speculative handshake completion. Both use `HTTP/2.0` or
`HTTP/1.1` when those protocols are known.

Socket diagnostics accompany the WARN failure record, or the INFO completion
record for caller cancellation. Trace callbacks can overlap and complete after a
request ends; snapshots are synchronized.
The final attempt supplies these diagnostics; the existing top-level durations
continue to accumulate across application retries. Completion records include
`inference_attempts` and `inference_timeout_budget`. The budget is the remaining
time at logical request creation, limited by both the configured upstream timeout
and the caller deadline. `upstream_status_code` records received response status,
including HTTP rejections classified in the response-body phase. Errors
encountered while copying non-200 response bodies appear alongside the HTTP
status in the failure warning. Retry records
also include the rejected response status when available. Retries scheduled after connection establishment failures
or model-key rejection emit the attempt number, `retry_reason`, error, authorization
identity, and available timing and connection fields from the failed attempt. A retry
reason records the decision to retry, not a guarantee that the next attempt
starts before the caller cancels.

Response-body failures, including non-streaming and non-200 responses, report
`response_body_bytes_read`, `response_body_read_failed`, and any observed
`response_io_failure`. When bytes were read, `response_last_read_ago` reports
how long ago that occurred. Byte counts refer to the relay input, after any
outer response decryption. A non-200 response reports these fields even when
its body was copied without an I/O error.

Stream failures also report `stream_elapsed`, `stream_chunks_processed`, and
`stream_end_marker_seen`. When a data chunk was processed, `stream_last_chunk_ago`
reports how long ago that occurred. Chunks processed do not prove client
receipt or generated tokens. SSE reassembly also records the end marker in its
returned statistics, including when subsequent completion validation fails.
Completion records include `downstream_headers_committed`, measured when
authorized inference returns, before any final handler-generated error response.
Failure records also include `downstream_bytes_written`; successful records omit
the response size. The byte count uses successful write counts, including partial
writes that return an error; it does not prove client receipt. An end marker does not establish successful
completion: remaining response bytes must still pass completion validation.
`response_io_failure` distinguishes observed body read, downstream write, and
downstream flush errors. Response interceptors preserve flush errors and record
that a flush commits headers. A failed flush prevents response success and does
not invalidate authorization. `response_body_read_failed` preserves an observed read
failure when writing or flushing the error response also fails. Body reads can
fail from network I/O, decryption, or context cancellation; this field does not assign blame to the provider.

The SSE scanner and non-streaming SSE reassembly return errors to the request
handler without a separate ERROR record. Caller cancellation uses the INFO completion record; other
failures retain the handler warning. A canceled context alone cannot establish
why the client stopped waiting. Compare these fields with the client's timeout
and cancellation logs and the provider's logs using the request time.

Regression coverage: [downstream flush failures](../../internal/proxy/response_flush_test.go),
[SPKI rejection](../../internal/tlsct/pinned_test.go),
[failed-handshake diagnostics](../../internal/tlsct/connection_diagnostics_test.go),
[proxy peer attribution](../../internal/tlsct/pinned_proxy_test.go),
[cancellation classification](../../internal/proxy/authorized_logging_test.go),
[emitted inference diagnostics](../../internal/proxy/authorized_diagnostic_logging_test.go),
[stream cancellation and authentication](../../internal/proxy/authorized_failure_test.go),
[connection waiting](../../internal/proxy/authorization_wait_test.go), and
[header waiting and reuse](../../internal/tlsct/inference_timing_test.go).
