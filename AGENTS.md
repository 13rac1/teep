# Code Agent Instructions for teep

Teep is a secure LLM inference API proxy (Go, stdlib `testing`, no frameworks):

- Teep verifies that API endpoints are running expected docker images in a CVM.
- Teep ensures requests and responses are encrypted at all times.
- Teep ensures this encryption is fully authenticated by TEE attestation.

Teep is designed to BLOCK REQUEST ACTIVITY when enforced validation factors fail. Read [the owning document map](docs/writing_style.md#owning-document-map) to locate the maintained reference guide for any subsystem before editing it.

## Data Flow

The Teep proxy receives an OpenAI-compatible chat request → resolves its provider and route →
acquires valid cached authorization or fetches and validates attestation per policy →
forwards (or blocks) the request.

The proxy serves concurrent inference requests to multiple models and providers from multiple consumers simultaneously. All code paths from the HTTP handler inward — including attestation caches, key pinning, connection pinning, supply-chain validation, and supply-chain caches — must be safe for concurrent use.

## Key Code Directories

- `cmd/teep/` — CLI entry point, subcommands (`serve`, `verify`), flag definitions.
- `internal/proxy/` — HTTP handler that accepts OpenAI-compatible requests and routes to providers.
- `internal/provider/` — Provider interface, `registry/` construction, shared protocol packages (`aci/`, `nearparse/`, `nearroute/`), and per-provider packages (`chutes/`, `nanogpt/`, `nearcloud/`, `neardirect/`, `phalacloud/`, `tinfoil/`, `venice/`).
- `internal/attestation/` — TDX, NVIDIA, sigstore, Rekor, and supply-chain verification.
- `internal/e2ee/` — End-to-end encryption sessions and relay logic.
- `internal/config/` — Configuration parsing and strict validation.
- `internal/jsonstrict/` — Strict JSON decoding with unknown and missing field detection.
- `internal/tlsct/` — TLS helpers, SPKI fingerprinting, and CT-aware HTTP clients.
- `internal/verify/` — Multi-factor verification orchestration and report generation.
- `internal/multi/` — Format-dispatching `ReportDataVerifier` for gateway providers with multiple backend formats.
- `internal/integration/` and `internal/capture/` — Live and captured integration tests and HTTP replay support.

## Core Commands

- Local tests and lint: `make check` (`go mod tidy` check, fmt, vet, `teeplint`, `golangci-lint`, unit tests with `-race`).
- Integration tests: `make integration` (slow; optional API keys or config).
- Provider verification reports: `make reports` (requires API keys or config).

## Git Workflow

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for commit messages, bug-fix commit rules, pull request splitting, and pull request templates.

- Organize work into clean, bisectable commits (one logical change or isolated bug fix per commit). Name each bug fix as a fix in the subject, include a failing-without-fix regression test and updated docs, and do not mix in unrelated refactors or features. Commit messages state problem, why, effect, what to verify, and `Ruleset:` and `Co-Authored-By:` trailers per [CONTRIBUTING.md](CONTRIBUTING.md#commits); code and comments explain mechanics, owning docs hold contracts, and review history and check output stay in the review and the check. Track review fixes with `git commit --fixup=<introducing-SHA>` and squash them on the local unpublished branch after integration-boundary review converges per [docs/workflows/review.md](docs/workflows/review.md#per-commit-and-fixup-tracking) and [local-branch squashing](docs/workflows/review.md#local-branch-squashing-and-post-squash-review).
- Related bug fixes, discovered bugs, hardening, and multi-phase plan work may share a pull request when each bug fix and logical change stays in its own commit. Split a change into its own pull request when it promotes a factor from allowed to enforced ([Enforcement and allow_fail](#enforcement-and-allow_fail)), requires its own multi-phase plan, changes repository rules (`AGENTS.md`, `CONTRIBUTING.md`, `docs/sensitive_data.md`, `docs/workflows/`, `docs/writing_style.md`, `.github/instructions/`), or raises a design question (`Point of discussion`) that would delay merging unrelated work. A pull request that changes repository rules must include the code, test, and documentation fixes needed for compliance; never leave known violations unfixed (avoiding aspirational rule drift). Never preserve known wrong behavior (hiding defects behind workarounds); fix the bug or record it in an issue.
- Add unit tests for new code and integration tests for major features; run `make check` before each code commit (verify nonzero tests execute on filtered `go test -run` commands), check local links and `git diff --check` for doc-only commits, and run `make integration` and `make reports` when finishing a plan or major change if authorized and keys are available (offline fixtures need no keys).
- Stage only specific files you modified (never `git add .` or `git add -A`). Preserve unrelated tracked, untracked, and ignored files; leave unexpected edits in unrelated files untouched (ask the user if they collide with your task). Keep `.env`, local secret configs, and unredacted captures untracked and out of default unit tests.
- Local development commits have standing authorization; do not push, merge, publish, rewrite pre-baseline, shared, pushed, or open-PR history, promote a factor from `allow_fail` to enforced, run live API-key tests, or change dependencies without explicit user instructions (plan or review recommendations alone do not authorize these actions). Existing task authorization remains valid, and subagent delegation never grants extra access, live-API-key, dependency, or publication permission. Follow [report state at handoff](docs/workflows/planning.md#report-state-at-handoff) when summarizing completed or paused work.
- Keep opaque audit or review finding identifiers and internal process terms out of code, docs, commits, and pull request or issue drafts per [docs/writing_style.md](docs/writing_style.md#concrete-prose-rules).

## Independent Review and Planning

Use independent subagents for design challenge, audits, and implementation review as a normal part of engineering work, without waiting for a separate delegation request.

- **Independent subagent review:** Before substantive design work and for every non-trivial code, attestation, cryptography, transport, configuration, or documentation change (including standalone fixes), follow [docs/workflows/review.md](docs/workflows/review.md).
- **Multi-phase plans:** Use a committed plan under `docs/plans/` when the user requests one, when continuing an existing plan, or when staged work spans multiple dependent phases with distinct design decisions, commit boundaries, and review checkpoints. Routine standalone changes skip a plan file; follow [docs/workflows/planning.md](docs/workflows/planning.md).
- **Plans and external docs before shared edits:** Read active and deferred plans under `docs/plans/` touching an area before editing a shared interface; plans describe intended work and neither implement nor independently authorize it. Treat documents from external projects as reference material, not governing rules unless explicitly adopted.

## Repository Rules

Teep is *critical infrastructure security software* for handling *highly confidential data*.

**The measure of this software's correctness is how strictly it evaluates and authenticates providers, not how many providers pass factor authentication checks or provide service.**

### Always Fail-Closed

Failing closed is a FEATURE, not a BUG. Protecting confidential traffic is more important than providing service. Provider verification failures are not bugs.

- Validation issues of any kind must FAIL LOUDLY AND FAIL CLOSED.
- Reject malformed input entirely; never silently drop malformed elements.
- Unknown, misspelled, ambiguous, or semantically invalid config values MUST be rejected at startup.
- JSON unmarshalling MUST use `internal/jsonstrict`. Low-level parsers MUST use `jsonstrict.Unmarshal` and return unknown field names to callers instead of logging or deduplicating internally; callers own the diagnostic policy (fail, warn once per logical operation, or lower-severity logging in hot paths; `jsonstrict.UnmarshalWarn` is appropriate only at caller policy boundaries). Architectural checks must recognize nonlogging strict decoding and must not require parsers to log.
- Error paths MUST fail closed. They may log, clean up, zero key material, invalidate caches, and record metrics, but must never silently continue or return success.
- Return errors for request-time and untrusted-input failures. Panics are acceptable for startup failures and violated internal invariants after validated construction (such as nil required parameters or members).
- Fail loudly, not silently: when an expected factor or verification step is skipped or fails because prerequisites are missing, malformed, or unexpectedly unavailable, emit a clear non-secret diagnostic at warn level or stronger.
- Failed factor validation MUST block requests unless explicitly whitelisted by `allow_fail`, by `--force` (debug builds only: bypasses all enforced factors), or by `--offline` (skips network-dependent checks such as Intel PCS, NRAS, sigstore, and Proof of Cloud).
- Positive-path integration tests MUST use the same factor enforcement as `teep verify` and `teep serve`. Unit and negative-path tests may select an explicit policy only when that policy behavior is itself under test.
- When a provider publishes attestation evidence for a route teep serves and teep has no verifier for that evidence type, teep MUST still fail closed (never pass or silently ignore it). A pull request that adds handling for an evidence type MUST implement full verification of that evidence rather than leaving an enforced factor failing. A refusal solely because teep lacks a verifier for an existing route's published evidence type is a missing verifier in teep, not a provider verification failure — file an issue recording the missing verifier and the required design decision rather than bypassing it.
- If you cannot make development progress due to a failing factor or other validation, STOP and ask for advice.

### Enforcement and allow_fail

- No provider passes every factor today. `allow_fail` lets a provider serve while every factor it fails stays in its report.
- Enforce a factor when the provider controls it and every instance in its fleet passes it. Allow a factor to fail when its value changes by hardware class or host, or when the values it needs come from a list the provider does not publish.
- When a provider cannot pass a factor, allow the factor to fail; do not pass it on other evidence.
- A failed allowed factor is a finding. Report it and record it in the provider's attestation gap document.
- Change a factor from allowed to enforced in its own pull request, stating the live fleet data that shows every instance passes it.

### Always Ensure Attestation Integrity

- Every forwarded request MUST be covered by a valid authorization from fully verified attestation for its provider, model or route, cryptographic identity, and key epoch.
- Nonces MUST originate from the client, not the server response (preventing stale-quote replay).
- Never trust provider-asserted "verified" fields without independent cryptographic verification.
- Provider and model routing MUST ensure uniqueness and determinism. Resolve an immutable route before verification or encryption; never change a shared provider's endpoint for an individual request.
- All production outbound HTTP and TLS clients (for inference, attestation, discovery, NRAS, Rekor, Sigstore, TUF, and Proof of Cloud) MUST be built through `internal/tlsct` so TLS 1.3, WebPKI, CT, and redirect policy cannot be bypassed — including forms `teeplint` does not catch (`http.DefaultClient`, `http.Get`, `http.Post`, `new(http.Client)`, or ad-hoc `http.Transport{}`). Every inference TLS handshake must use TLS 1.3, pass WebPKI, and enforce CT validation before sending request bytes.
- An attestation cache miss MUST initiate or join full re-attestation; never pass through unverified.
- Publish the report, authenticated encryption key, and transport identity as one authorization; never maintain an independent pin cache with a different lifetime.
- Connection reuse, TLS-SPKI and E2EE pool scoping, HTTP/2 multiplexing, `Connection: close` restrictions, cache eviction, ACI/1 keyset `not_after` lifetimes, NRAS admission rechecks, approval withdrawal, redirect policy, and retry and invalidation rules are normative in [docs/transport/README.md](docs/transport/README.md), [docs/transport/retries.md](docs/transport/retries.md), and [docs/transport/redirects.md](docs/transport/redirects.md). Read and enforce these documents for any transport, caching, or provider change.

### Always Ensure Cryptographic Safety

- All cryptographic comparisons MUST be constant-time (`subtle.ConstantTimeCompare`) to prevent timing side channels. Never use `==`, `!=`, `bytes.Equal`, or `strings.EqualFold` on secrets, keys, fingerprints, nonces, or hashes.
- ALWAYS authenticate encryption keys via attestation binding.
- ALWAYS use authenticated encryption. No plaintext fallback.
- Tests that exercise TLS clients or network trust MUST use a TLS test server, normally `httptest.NewTLSServer()`.
  - Plain HTTP is permitted only when plaintext behavior is the subject of the test and the existing lint policy allows it.
  - When a production client must retain system WebPKI configuration, use `testtls.RunWithFallbackRoot` and `authority.NewTLSServer`.
  - Never set custom roots or `InsecureSkipVerify` on the production transport.
- Tests of cryptographic behavior MUST exercise the production cryptographic pathway rather than replacing it with plaintext or unauthenticated mocks.
- Nonce generation MUST use `crypto/rand`. Fail on error; never use a weak source.
- Zero ephemeral key material after use on success, failure, cancellation, and retry paths.

### Always Ensure Concurrency Safety

- **No package-level variables written after init** (prevents data races and cross-request policy bleed). State that varies per-request or per-provider must live on a struct or be passed as a parameter.
- Exported package-level `var` declarations holding security policy or runtime state are forbidden unless truly immutable and callers cannot mutate the underlying value (no mutable maps, slices, or pointers).
- Prefer dependency injection (constructor parameters, struct fields, function arguments) over globals for anything that could differ between callers.
- Use `sync.Mutex` or `sync.RWMutex` for shared data structures, channels for goroutine coordination, and `sync.Once` for lazy initialization.
- Shared verification MUST use a bounded context owned by the server. One client's cancellation must not cancel verification needed by another client or invalidate shared authorization.
- Request outcomes may update or remove only the authorization generation that the request used, never a replacement generation. Recheck initial NRAS admission time eligibility and invalidation before publishing shared verification results.
- Add concurrent tests (`sync.WaitGroup` and parallel goroutines) when manipulating shared state, with integration coverage, and run `make check` and `make integration` (`go test -race`).

### Always Protect Sensitive Data

- NEVER log, print, wrap into error outputs, include in metrics, headers, or URLs, or persist API keys, inference content, or unredacted upstream error prose (provider 4xx and 5xx error bodies can echo prompts or credentials). From client inference requests and upstream inference responses, log only the allowlisted protocol metadata in [docs/sensitive_data.md](docs/sensitive_data.md) (which owns the inference-content definition, loggable metadata allowlist, and wider operator-diagnostic latitude for `teep verify`, since it handles only synthetic probe traffic and API keys while still prohibiting API-key leaks); proxy-generated transport, attestation, and authorization diagnostics follow [inference diagnostics](docs/transport/README.md#inference-diagnostics).
- All logs go to `stderr` (`stdout` is reserved for CLI reports and command output such as `teep verify`).
- Redact API keys in logs with `config.RedactKey` (first few characters only), never inspect or print live API keys unnecessarily, and check permissions on config files containing secrets.

### Always Ensure Low Cyclomatic Complexity

Functions must not exceed cyclomatic complexity 32 (enforced by `gocyclo` via `golangci-lint`). Plan decomposition before writing code: each function should do one thing at one level of abstraction, with orchestrators delegating distinct verification steps, network I/O, or branching logic to named helpers. See [reference entry points](docs/providers/README.md#reference-entry-points) and [the transport reference](docs/transport/README.md) when adding providers or verification logic.

### Provider-Independent Rules

Only provider construction (`registry.New` in `internal/provider/registry`) selects code by provider name. Outside that package, never compare a provider's name to branch on behavior, so new providers cannot silently miss branches (configuration, measurement, and environment-variable defaults are the exception because each provider has distinct static defaults) — including forms `teeplint` does not see (named constants, `strings` or `slices` functions, or maps keyed by name). Add a capability field that every provider sets in `registry.New` and apply the rule to every provider that sets it. See [docs/providers/README.md](docs/providers/README.md#provider-independent-rules).

### Follow Go Conventions

- Follow Effective Go idioms and conventions.
- Before adding new state, caches, configuration options, or abstractions, justify the concrete requirement and check Go standard library or existing package guarantees rather than building speculative frameworks or wrapper enforcement.
- Prefer DEFENSE IN DEPTH validation: a check of a different kind, not the same property re-checked in a second place (see [defense in depth](docs/writing_style.md#security)).
- Bound all reads from untrusted sources (HTTP bodies, JSON arrays). Exceeding a read bound MUST fail closed (for example, by reading `max+1` bytes and rejecting oversize input), never silently truncate via a bare `io.LimitReader` (preventing memory exhaustion and silent data corruption).
- Do not introduce or tighten arbitrary local caps, queues, timers, or failure switches: identify the concrete resource, external contract, or security invariant and check existing guards first (generic caution and existing limits are not precedent). Do not stack whole-work deadlines or replace removed timers with huge durations; keep timeout and lifetime contracts distinct (connection setup, shared verification, caller inference deadlines, and cryptographic or keyset `not_after` lifetimes; see [the transport reference](docs/transport/README.md)), let valid streaming work finish while making progress, and never conflate transport timeouts with attestation or keyset validity.
- Prefer mocks over live tests: any live-network test must require `TEEP_LIVE_TESTS` or API keys. Offline capture or replay fixtures and test timeouts never establish runtime deadlines or live fleet-wide factor qualification.
- Security and verification changes require both allowed-path and forbidden-path test evidence (including verifier and upstream failure behavior); static inspection alone is insufficient. Fail-closed, retry, and failure-policy tests must assert forbidden side effects stay absent (such as upstream bytes sent, unverified cache publication, or eviction of a replacement generation), and timeout or failure-policy changes must cover slow progress vs. stalls and unrelated concurrent progress.
- ALWAYS add regression test coverage for code review issues and audit findings.

### Maintain Documentation

- Keep documentation consistent with the implementation in the same change that alters behavior. Describe current contracts, supported use, and limitations without edit chronology or test-internal narration.
- Place each subject once in its owning document per [the owning document map](docs/writing_style.md#owning-document-map), link from related docs, and check links, code references, and examples. Use [docs/providers/README.md](docs/providers/README.md#provider-documentation-requirements) for per-provider documentation requirements.
- Security and architecture documents (`docs/attestation_gaps/`, `docs/providers/`, `docs/transport/`, `docs/sensitive_data.md`, `README_ADVANCED.md`, `docs/measurement_allowlists.md`, `docs/api_support.md`) and plans (`docs/plans/`) require source-verified technical review and adversarial security-impact checks before approval per [docs/workflows/review.md](docs/workflows/review.md#documentation-and-plan-review).
- Active plans live in `docs/plans/` and follow [docs/workflows/planning.md](docs/workflows/planning.md). Before completing a plan, move enduring contracts into owning docs, update inbound links, and delete the completed plan (do not create an archive).
- Sync [.github/instructions/](.github/instructions/) with `AGENTS.md` and repeated owning rule docs (`docs/sensitive_data.md`, `CONTRIBUTING.md`, `docs/providers/README.md`, `docs/writing_style.md`) in the same change; never retain conflicting or weaker security requirements. Keep `AGENTS.md` at or under 24,000 bytes (CI-enforced so agent harnesses do not truncate it), and state intent inline for every rule restriction, prohibition, and exception per [docs/writing_style.md](docs/writing_style.md#documentation-maintenance).

### Writing Style

Use ASD-STE100 (Simplified Technical English) in documentation, comments, commit messages, pull request and issue drafts, and user-visible strings: active voice, one meaning per word, no decorative metaphors or idioms, no invented compound words. A metaphor is allowed only when it is the externally defined name of the thing; "gate" refers only to a physical fence (never use it for checks, conditions, or enforcement). See [docs/writing_style.md](docs/writing_style.md) for documentation maintenance rules, concrete prose rules, metaphor rules, and approved terms.

### No Fallbacks or Backwards Compatibility

- NEVER weaken or bypass factor validation, unless explicitly disabled via `--offline`, `--force`, or an `allow_fail` policy.
- NEVER fall back to plaintext, accept or use empty keys, or perform unauthenticated cryptography.
- NEVER send a request to an endpoint that the provider's E2EE protocol does not support while E2EE is enabled; refuse it. See [why teep refused my request](docs/api_support.md#why-teep-refused-my-request) for opting out with `e2ee = false` (and `e2ee_usable` in `allow_fail` if enforced), which uses TLS bound by attestation only for providers with TLS binding.
- NEVER convert an error into successful or less strictly validated behavior through a fallback path.
- NEVER add exemptions to `teeplint` or `golangci-lint` (`//nolint`) for new code (exemptions silently disable mechanical security checks).
- Tests verify contracts, not vice versa: NEVER loosen security contracts, weaken `go.mod` or CI toolchain checks, remove contract documentation to make checks pass, or special-case production code to bypass security behavior.
- Teep does NOT preserve backwards compatibility with retired code revisions, retired provider API versions, old config file formats, old CLI commands, or previous internal API behaviors. Supporting distinct formats that a provider actively serves in production is permitted only when each format is strictly verified with no silent downgrade between them.
