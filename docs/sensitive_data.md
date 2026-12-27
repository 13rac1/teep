# Sensitive Data and Loggable Metadata

This document owns the repository-wide rules for protecting sensitive data in
logs, error outputs, metrics, headers, URLs, and persisted files, caches, or
captures. It applies across every package in the repository (including
`cmd/teep/`, `internal/proxy/`, `internal/tlsct/`, `internal/verify/`,
`internal/e2ee/`, `internal/config/`, `internal/capture/`,
`internal/attestation/`, `internal/jsonstrict/`, and all provider packages).
`teep verify --capture` persists synthetic probe exchanges locally for
operator debugging; keep unredacted captures untracked and out of Git until
redacted (see [AGENTS.md](../AGENTS.md#git-workflow) and
[planning workflow](workflows/planning.md#updating-progress-in-place)).

All logs go to `stderr`; `stdout` is reserved for CLI reports and command
output such as `teep verify` and `teep verify --reverify`.

## Prohibited Data

Teep never logs, prints, wraps into error outputs, includes in metrics,
headers, or URLs, or persists:

- API keys (redact API keys in logs to the first few characters only, and never
  inspect or print live API keys unnecessarily; loaders of config files
  containing secrets must check file permissions and emit a warning on `stderr`
  when group or world read or write bits are set (`0o066`, recommending `0600`)
  so operators notice unsafe permissions without blocking startup on shared
  mounts).
- Inference content.
- Unredacted upstream error prose (provider 4xx and 5xx error bodies can echo
  prompts or credentials).

Zero ephemeral key material after use on success, failure, cancellation, and
retry paths so private keys do not linger in process memory.

### Definition of Inference Content

Inference content is every value that a client sends to a model or that the
model returns, in a body, header, or URL, other than the protocol metadata
listed below. It includes:

- Prompts and messages
- Completion, delta, and reasoning text
- Embeddings
- Tool definitions, tool-call names, and tool-call arguments
- Audio and image bytes
- The `message` and `param` fields of an upstream error object

This rule also applies to the requests that `teep verify` sends, subject only
to the operator diagnostic exception below.

## Allowed Protocol Metadata

From client inference requests and upstream inference responses, only this
protocol metadata may be logged:

- The endpoint, the provider, the query-stripped request URL path when it is a
  bounded printable non-space ASCII token (at most 128 bytes; otherwise byte
  length only), a validated `Host` header value (after hostname or IP
  normalization; malformed `Host` headers are not logged), and model selection
  metadata (the routed model name, or an unrouted model string when it is a
  bounded printable non-space ASCII token of at most 128 bytes; prose, control
  characters, or oversized values are logged by byte length only)
- Schema and protocol field names (such as unknown or missing JSON field names
  reported by `jsonstrict`), and bounded printable non-space ASCII upstream
  response header names (never header values, at most 128 bytes per name and
  bounded in count), provided parsing does not allow untrusted values,
  inference content, or API keys to be confused for field-name metadata
- The HTTP status and the response media type (parsed `type/subtype` without
  parameters, at most 64 bytes, or `"other"`)
- A standard request method or `"other"`
- Whether the request streams, and the boolean flags and message indexes that
  teep reads from a request's structure
- Timings, byte lengths, and counts
- Message role names from a fixed set (or `"other"`)
- The `type` and `code` fields of an upstream error object when each is a
  string of 1 to 64 characters from `[a-z0-9_.-]` (code must check that limit
  before logging them, and a test must cover the check)

Never log values from inference requests or responses outside this list, and
never log raw unparsed headers, paths, or bodies where a parsing failure could
expose inference content or API keys as metadata. Proxy-generated transport, attestation, and authorization diagnostic fields follow
[inference diagnostics](transport/README.md#inference-diagnostics), and
redacted API keys use `config.RedactKey`.

### Threat Model and Scope

These rules prevent teep from logging user prompts, messages, completions,
configured credentials, or raw request and response payloads during normal API
operation and expected error handling. They do not defend against an
adversarial client placing secrets or prompts into protocol
metadata fields (such as `model` or `URL.Path`), or against a malicious or
malfunctioning provider placing secrets or PII inside JSON schema field names
or upstream error messages. Bounded metadata validation (the 128-byte printable non-space ASCII token check
on URL paths, unrouted `model` strings, and upstream response header names, and
length and count caps on `jsonstrict` SSE field diagnostics) prevents
accidental prose, control characters, or oversized payloads from reaching logs
while keeping operator diagnostics usable. Length- and count-bounded
`jsonstrict` schema field names do not require a separate non-space ASCII
filter because `slog` escapes control characters, schema keys come from JSON
object member names rather than untrusted prose, and `teep verify` probes
handle no user inference content.

Unauthenticated attestation-collateral and hardware-registry endpoints (Intel
PCS, NVIDIA NRAS, Proof of Cloud, Rekor, Sigstore, and CT log lists) receive
neither user inference content nor provider API keys and are outside
sensitive-data redaction scope. Their HTTP response reads remain bounded per
[AGENTS.md](../AGENTS.md#follow-go-conventions), and formatting untrusted peer
strings with `%q` prevents raw control-character injection without requiring
sensitive-data redaction or per-field byte caps across every structured error.

## Diagnostic Exception for `teep verify` and Attestation Fetches

`teep verify` is an operator-run diagnostic command that handles only teep's own
synthetic probe traffic and API keys (no user inference content). Likewise,
attestation fetches (`FetchAttestationJSON` and `FetchAttestationWithTLS` in
[internal/provider/fetch.go](../internal/provider/fetch.go)) send only model
names, client nonces, and API keys (no user inference content). Because neither
path processes user inference traffic, they have wider latitude for bounded,
printable, API-key-redacted error diagnostics while still prohibiting API-key
leaks and raw unredacted payloads or headers: `standaloneInferenceError`
([internal/verify/tls_inference.go](../internal/verify/tls_inference.go)),
`doE2EEChutesStreamTest`
([internal/verify/e2ee.go](../internal/verify/e2ee.go)), and
`FetchAttestationJSON` and `FetchAttestationWithTLS`
([internal/provider/fetch.go](../internal/provider/fetch.go)) may report
upstream non-200 or Chutes `e2e_error` text through
`provider.UpstreamErrorMessage`
([internal/provider/upstream_error.go](../internal/provider/upstream_error.go)),
only after:

1. Rejecting bodies over 64 KiB (omitting the body rather than silently
   truncating it), extracting a decoded JSON string error field
   (`error.message`, or `detail`, `message`, or string `error` when redacting
   an API key, failing closed if the decoded field still contains JSON
   backslash escape sequences) or a plain-text body (failing closed on
   undecoded JSON, embedded JSON syntax, or JSON escape sequences when an API
   key is configured), and replacing any occurrence of the configured provider
   API key with `config.RedactKey(apiKey)` (or `"****"` when the caller omits
   a prefix).
2. Stripping control and other non-printable runes, re-applying API-key
   redaction across stripped and whitespace-normalized characters so split keys
   are also removed, and bounding the output to at most 200 runes.

Proxy inference request paths (`teep serve` forwarding client inference
requests) and model or discovery listers never use
`provider.UpstreamErrorMessage` and must never log or wrap upstream error
prose.
