# Code Agent Instructions for teep

Teep is a secure LLM inference API proxy (Go, stdlib `testing`, no frameworks):

- Teep verifies that API endpoints are running expected docker images in a CVM.
- Teep ensures requests and responses are encrypted at all times.
- Teep ensures this encryption is fully authenticated by TEE attestation.

Teep is designed to BLOCK REQUEST ACTIVITY when enforced validation factors fail.

## Data Flow

The Teep proxy receives an OpenAI-compatible chat request → resolves its provider and route →
acquires valid cached authorization or fetches and validates attestation per policy →
forwards (or blocks) the request.

The proxy receives concurrent API inference requests to multiple models from multiple client API consumers simultaneously, and should support expansion to handle multiple concurrent providers. All code paths from the HTTP handler inward must be safe for concurrent use. All attestation caches, key pinning, connection pinning, supply chain validation, and supply chain caches must also be safe for concurrent use via multiple clients performing simultaneous access of multiple providers and models.

## Key Code Directories

- `cmd/teep/` — CLI entry point, subcommands (`serve`, `verify`), flag definitions.
- `internal/proxy/` — HTTP handler that accepts OpenAI-compatible requests and routes to providers.
- `internal/provider/` — Per-provider attestation and connection logic (subdirs: `nearcloud/`, `neardirect/`, `chutes/`, `venice/`, `nanogpt/`, `phalacloud/`, `tinfoil/`).
- `internal/attestation/` — TDX, NVIDIA, sigstore, Rekor, and supply-chain verification.
- `internal/e2ee/` — End-to-end encryption sessions and relay logic.
- `internal/config/` — Configuration parsing and strict validation.
- `internal/jsonstrict/` — Wrapper around github.com/13rac1/jsonstrict for strict JSON decoding with unknown/missing field detection.
- `internal/tlsct/` — TLS helpers, SPKI fingerprinting, and certificate-transparency-aware HTTP clients.
- `internal/verify/` — Orchestrates multi-factor verification and report generation.
- `internal/multi/` — Concurrent multi-provider verification.
- `internal/integration/` — Live and captured integration coverage, including provider replay testdata.
- `internal/capture/` — HTTP capture and replay support for deterministic attestation tests.

## Core Commands

- Run local tests: `make check` (go mod tidy check, fmt, vet, lint, and unit tests).
- Run full integration tests: `make integration` (slow; optional API keys or config).
- Generate provider verification reports: `make reports` (requires API keys or config).

## Git Workflow

This repository is managed by Git and hosted on GitHub.

- To keep Git history reviewable and bisectable without WIP or unsquashed `fixup!` noise, organize multi-phase work into clean, coherent commits (for example, one commit per logical change or isolated bug fix; track review fixes with `git commit --fixup=<introducing-SHA>` and squash them into their introducing commits on the local unpublished working branch after the next integration-boundary review converges; see [docs/workflows/review.md](docs/workflows/review.md#per-commit-and-fixup-tracking) and [local-branch squashing](docs/workflows/review.md#local-branch-squashing-and-post-squash-review)).
- Put each bug fix in its own commit, named as a fix in the subject, with a regression test that fails without the fix and the documentation that described the old behavior. Do not mix unrelated refactors or feature changes into a bug-fix commit.
- Related bug fixes, bugs found during other work, hardening, and multi-phase plan work may share a pull request when each bug fix and logical change stays in its own commit. To reduce review friction and avoid delaying uncontroversial work behind open decisions, split a change into its own pull request when it promotes a factor from allowed to enforced (see [Enforcement and allow_fail](#enforcement-and-allow_fail)), requires its own multi-phase plan, changes repository rules (`AGENTS.md`, `CONTRIBUTING.md`, `docs/workflows/`, `docs/writing_style.md`, `.github/instructions/`), or raises a design question (`Point of discussion`) that would delay merging unrelated work. Never add code that preserves known wrong behavior so that other work can proceed; fix the bug or record it in an issue.
- Ensure new code has unit test coverage before committing.
  - Run `make check` before each code commit (for doc-only commits, check links and `git diff --check`). When running filtered `go test -run` commands, verify nonzero tests executed (`go test -run` silently exits 0 when no test name matches).
  - Stage only specific files you modified. Do not use `git add .` or `git add -A`. Preserve unrelated tracked, untracked, and ignored files; leave unexpected edits in unrelated files untouched (ask the user if they collide with your task), and keep `.env`, local secret configs, and unredacted captures untracked and out of default unit tests.
  - Do not push, merge, publish, or rewrite pre-baseline, shared, pushed, or open-PR history without explicit user instructions (plan or review recommendations alone do not authorize this). Existing task authorization remains valid (do not repeatedly ask for approval on already-authorized local work), and delegating work to subagents never grants extra access, live-API-key, dependency, or publication permission. Follow [report state at handoff](docs/workflows/planning.md#report-state-at-handoff) when summarizing completed or paused work.
- Ensure major features have integration test coverage upon plan completion.
  - Run `make integration` and `make reports` when finishing a plan or any major change.
- Keep opaque audit or review finding identifiers and internal process terms out of code, docs, commits, and pull request or issue drafts per [docs/writing_style.md](docs/writing_style.md#concrete-prose-rules).
- A pull request body follows [the pull request template](.github/PULL_REQUEST_TEMPLATE.md): Problem, Change, Effect and To verify, and a Point of discussion only for a design question that the reviewer must decide. A change to `docs/attestation_gaps/` or `docs/providers/` uses [the document template](.github/PULL_REQUEST_TEMPLATE/document.md), and a change to `docs/plans/` uses [the plan template](.github/PULL_REQUEST_TEMPLATE/plan.md); choose one with `gh pr create --template <name>.md` or `?template=<name>.md` on the compare URL.

## Independent Review and Planning

Use independent subagents for design challenge, audits, and implementation review as a normal part of engineering work, without waiting for a separate delegation request.

- **Independent subagent review:** Before substantive design work and for every non-trivial code, attestation, cryptography, transport, configuration, or documentation change (including standalone fixes), follow [docs/workflows/review.md](docs/workflows/review.md).
- **Multi-phase plans:** Use a committed plan under `docs/plans/` when the user requests one, when continuing an existing plan, or when staged work spans multiple dependent phases with distinct design decisions, commit boundaries, and review checkpoints. Routine standalone changes use the independent review workflow above without a plan file. Before creating, revising, executing, or completing a plan, follow [docs/workflows/planning.md](docs/workflows/planning.md).
- **Plans and external docs before shared edits:** Read active and deferred plans under `docs/plans/` touching an area before editing a shared interface; plans describe intended work and neither implement nor independently authorize it. Treat documents from external projects as reference material, not governing rules unless explicitly adopted.

## Repository Rules

Teep is *critical infrastructure security software* for handling *highly confidential data*.

**The measure of this software's correctness is how strictly it evaluates and authenticates providers, not how many providers pass factor authentication checks or provide service.**

To ensure data confidentiality and integrity, adhere to the following rules:

### Always Fail-Closed

Failing closed is a FEATURE, not a BUG. It is more important to protect confidential traffic than it is to provide service. Provider verification failures are not bugs.

- Validation issues of any kind must FAIL LOUDLY AND FAIL CLOSED.
- Reject malformed input entirely; never silently drop malformed elements.
- Unknown, misspelled, ambiguous, or semantically invalid config values MUST be rejected at startup.
- JSON unmarshalling MUST use the internal/jsonstrict parser.
- All low-level parsers MUST return unknown field names to callers instead of logging or deduplicating them internally. Callers own the policy decision to fail, warn once per logical operation, or use lower-severity logging in hot paths.
- Use `jsonstrict.Unmarshal` in low-level parsers. `jsonstrict.UnmarshalWarn` is appropriate only where the caller owns the diagnostic policy. Architectural checks must recognize nonlogging strict decoding; they must not require parsers to log.
- Error paths MUST fail closed. They may also log, clean up, zero key material, invalidate caches, and record metrics, but must never silently continue or return success.
- Return errors for request-time and untrusted-input failures. Panics are acceptable for startup failures and violated internal invariants after validated construction (such as nil values for required parameters and members).
- Fail loudly, not silently: when an expected factor or verification step is skipped or fails because prerequisites are missing, malformed, or unexpectedly unavailable, emit a clear non-secret diagnostic at warn level or stronger.
- Failed factor validation MUST block requests unless specifically whitelisted by `allow_fail`, by `--force` (debug builds only: bypasses all enforced factors), or by `--offline` (skips network-dependent checks such as Intel PCS, NRAS, sigstore, and Proof of Cloud).
- Positive-path integration tests MUST use the same factor enforcement as `teep verify` and `teep serve`. Unit and negative-path tests may select an explicit policy only when that policy behavior is itself under test.
- When a provider publishes attestation evidence for a route teep serves and teep has no verifier for that evidence type, teep MUST still fail closed (never pass or silently ignore it). A pull request that adds support for handling an evidence type MUST implement full verification of that evidence rather than leaving an enforced factor failing. A refusal solely because teep has no verifier for an existing route's published evidence type is a missing verifier in teep, not a provider verification failure — file an issue recording the missing verifier and the design decision it requires rather than bypassing it.
- If you can't make development progress due to a failing factor or other validation, STOP and ask for advice.

### Enforcement and allow_fail

- No provider passes every factor today. A policy that enforces every factor
  blocks every provider. `allow_fail` lets a provider serve while every factor
  it fails stays in its report.
- Enforce a factor when the provider controls it and every instance in its
  fleet passes it. Allow a factor to fail when its value changes by hardware
  class or by host, or when the values it needs come from a list the provider
  does not publish.
- When a provider cannot pass a factor, allow the factor to fail. Do not pass it
  on other evidence.
- A failed allowed factor is a finding. Report it, and record it in the
  provider's attestation gap document.
- Change a factor from allowed to enforced in its own pull request. State the
  live fleet data that shows every instance passes it.

### Always Ensure Attestation Integrity

- Every forwarded request MUST be covered by a valid authorization from fully verified attestation for its provider, model or route, cryptographic identity, and key epoch.
- Nonces MUST originate from the client, not the server response.
- Never trust provider-asserted "verified" fields without independent cryptographic verification.
- Provider and model routing MUST ensure uniqueness and determinism.
- Resolve an immutable route before verification or encryption. Do not change a shared provider's endpoint for an individual request.
- All production outbound HTTP and TLS clients (for inference, attestation, discovery, NRAS, Rekor, Sigstore, TUF, and Proof of Cloud) MUST be built through `internal/tlsct` so TLS 1.3, WebPKI, CT, and redirect policy cannot be bypassed — including forms `teeplint` does not catch (`http.DefaultClient`, `http.Get`, `http.Post`, `new(http.Client)`, or ad-hoc `http.Transport{}`). Every inference TLS handshake must use TLS-1.3, pass WebPKI, and CT validation must remain enforced, before sending the request.
- An attestation cache miss MUST initiate or join full re-attestation; never pass through unverified.
- Publish the report, authenticated encryption key, and transport identity as one authorization; do not maintain an independent pin cache with a different lifetime.
- All connection reuse, TLS-SPKI and E2EE pool scoping, HTTP/2 multiplexing, `Connection: close` restrictions, cache eviction, ACI/1 keyset `not_after` lifetimes, NRAS admission rechecks, approval withdrawal, redirect policy, and retry and invalidation rules are normative and maintained in [docs/transport/README.md](docs/transport/README.md), [docs/transport/retries.md](docs/transport/retries.md), and [docs/transport/redirects.md](docs/transport/redirects.md). Read and enforce these documents for any transport, caching, or provider change.

### Always Ensure Cryptographic Safety

- All cryptographic comparisons MUST be constant-time (`subtle.ConstantTimeCompare`). Never use `==`, `!=`, `bytes.Equal`, or `strings.EqualFold` on secrets, keys, fingerprints, nonces, or hashes.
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

- **No package-level variables written after init.** State that varies per-request or per-provider must live on a struct or be passed as a parameter.
- Exported package-level `var` declarations holding security policy or runtime state are forbidden unless they are truly immutable and callers cannot mutate the underlying value. Do not expose maps, slices, or pointers that callers can modify.
- Prefer dependency injection (constructor parameters, struct fields, function arguments) over globals for anything that could differ between callers.
- Use `sync.Mutex` or `sync.RWMutex` for protecting shared data structures (caches, maps). Prefer channels for coordination between goroutines. Use `sync.Once` for safe lazy initialization.
- Shared verification MUST use a bounded context owned by the server. One client's cancellation must not cancel verification needed by another client or invalidate shared authorization.
- Request outcomes may update or remove only the authorization generation that the request used. They MUST NOT change a replacement generation. Recheck initial NRAS admission time eligibility and invalidation before publishing shared verification results.
- Add concurrent test cases (using `sync.WaitGroup` and parallel goroutines) when manipulating shared state. Ensure integration-level coverage of these cases.
- Always run `make check` and `make integration` to ensure new and existing concurrency tests pass (all tests use `go test -race`).

### Always Protect Sensitive Data

- NEVER log, print, wrap into error outputs, include in metrics, headers, or URLs, or persist API keys, inference content, or unredacted upstream error prose (provider 4xx and 5xx error bodies can echo prompts or credentials). Inference content is every value that a client sends to a model or that the model returns, in a body, header or URL, other than the protocol metadata listed below. It includes prompts and messages, completion, delta and reasoning text, embeddings, tool definitions, tool-call names and arguments, audio and image bytes, and the message and param of an upstream error object. The rule also holds for the requests that `teep verify` sends.
- Only this protocol metadata may be logged: the endpoint, the provider, the model name that routes the request, the HTTP status, the response media type, a standard request method or "other", whether the request streams, the boolean flags and message indexes that teep reads from a request's structure, timings, byte lengths and counts, message role names from a fixed set, and the type and code of an upstream error object when each is a string of 1 to 64 characters from `[a-z0-9_.-]`. The code checks that limit before it logs them, and a test covers the check.
- Redact API keys in logs to first few characters only, and never inspect or print live API keys unnecessarily.
- Config files containing secrets should have permission checks.

### Always Ensure Low Cyclomatic Complexity

Functions must not exceed cyclomatic complexity 32 (enforced by `gocyclo` via golangci-lint). **Plan the decomposition before writing code** — do not write a monolithic function and refactor after.

Each function should do one thing at one level of abstraction. When a function handles multiple verification steps, network I/O, or branching logic, extract named helpers. The orchestrator should read like a checklist:

```go
// Good: orchestrator calls named helpers
func (v *Verifier) verifyEvidence(...) (*Report, error) {
    raw, err := v.fetchAttestation(...)
    if err != nil {
        return nil, err
    }
    tdxResult := v.verifyTDX(ctx, raw, nonce)
    nvidiaResult, nrasResult := v.verifyNVIDIA(ctx, raw, nonce)
    bindingResult := v.verifyTransportBinding(raw, tdxResult)
    compose, repos, digests, sig, rekor := v.verifySupplyChain(ctx, raw, tdxResult)
    return buildReport(...)
}
```

Reference implementations to mirror when adding providers or verification logic:

- **HTTP and TLS transport:** Follow [the transport reference](docs/transport/README.md), including retry contracts, redirect policy, and provider migration tests.
- **Attestation verification:** `internal/proxy/proxy.go:fetchVerified` and `internal/verify/verify.go:runEvidence`
- **Proxy handler:** `internal/proxy/proxy.go:handleChat`

### Provider-Independent Rules

Only provider construction (`registry.New` in `internal/provider/registry`) selects code by provider name. Outside that package, no check compares a provider's name. When one provider needs a rule, add a field that every provider sets, such as `UsesTLSBinding`, and apply the rule to every provider that sets it.

- teeplint fails on an `==`, `!=` or `case` with a provider name as a string literal outside `internal/provider/registry`, and on a case of `registry.New` that does not set a checked field. `make check` runs it.
- teeplint does not see a named constant, a `strings` function or a map keyed by the name. Do not use one of these forms to select behavior by provider name.

### Follow Go Conventions

- Follow Effective Go idioms and conventions.
- Before adding new state, caches, configuration options, or abstractions, justify the concrete requirement and check Go standard library or existing package guarantees rather than building speculative frameworks or wrapper enforcement.
- When uncertain, prefer DEFENSE IN DEPTH validation: a check of a different kind, not the same property re-checked in a second place (see [defense in depth](docs/writing_style.md#security)).
- Bound all reads from untrusted sources (HTTP bodies, JSON arrays). Exceeding a read bound MUST fail closed (for example, by reading `max+1` bytes and rejecting oversize input), never silently truncate attestation, collateral, JSON, or response data through a bare `io.LimitReader`.
- Do not introduce arbitrary local caps, queues, timers, or failure switches: before adding or tightening a limit or timeout, identify the concrete resource, external contract, or security invariant and check existing guards (generic caution and existing limits are not precedent). Do not stack whole-work deadlines or replace removed timers with huge durations; keep timeout and lifetime contracts distinct (connection setup, shared verification, caller inference deadlines, and cryptographic or keyset `not_after` lifetimes; see [the transport reference](docs/transport/README.md)), let valid streaming work finish while making progress, and never conflate transport timeouts with attestation or keyset validity.
- Prefer mocks over live tests: any live-network test must require the `TEEP_LIVE_TESTS` environment variable or API keys. Offline capture or replay fixtures and test timeouts never establish runtime deadlines or live fleet-wide factor qualification.
- Security and verification changes require both allowed-path and forbidden-path test evidence (including verifier and upstream failure behavior); static inspection alone is insufficient. Fail-closed, retry, and failure-policy tests must assert forbidden side effects stay absent (such as upstream bytes sent, unverified cache publication, or eviction of a replacement generation), and timeout or failure-policy changes must cover slow progress vs. stalls and unrelated concurrent progress.
- ALWAYS add regression test coverage for code review issues and audit findings.

### Maintain Documentation

- Keep documentation consistent with the implementation in the same change that alters behavior. Describe the current contracts, supported use, and limitations; do not preserve every implementation detail or a running history of edits.
- Use [README.md](README.md) for setup and use, [README_ADVANCED.md](README_ADVANCED.md) for architecture and attestation, and [API support](docs/api_support.md) for endpoint support and encryption restrictions. Update related examples when configuration or CLI behavior changes.
- Keep shared HTTP and TLS behavior in [the transport reference](docs/transport/README.md), including its retry, redirect, and testing documents. Update linked regression tests and test names when behavior or coverage changes. Provider documents should link to these shared contracts rather than duplicate them.
- Expand [provider documentation](docs/providers/) to cover every supported provider, using [Tinfoil provider support](docs/providers/tinfoil/tinfoil_support.md) as the reference for structure and depth. When adding or changing a provider, add or update its documentation for configuration, supported endpoints, routing, trust boundaries, attestation evidence and binding, TLS and E2EE behavior, supply-chain verification, factor enforcement, known limitations, and test coverage. Describe each provider's verified guarantees, including differences between direct and gateway modes.
- Keep [measurement allowlists](docs/measurement_allowlists.md) and [attestation gaps](docs/attestation_gaps/README.md) consistent with validation and known limitations. Distinguish what teep independently verifies from provider assertions and verification delegated to a gateway.
- Security and architecture documents (`docs/attestation_gaps/`, `docs/providers/`, `docs/transport/`, `README_ADVANCED.md`, `docs/measurement_allowlists.md`, and `docs/api_support.md`) state security facts, so their review is a technical review, not a style review. Before approval, check each statement about what teep verifies, allows, retries, or pins in the code, with file and function; check each statement about a provider's code or service at the commit or dated capture that the document cites; and have an adversarial reader check the attacker, the gain, and the control of each security impact item. A finding names the source line that contradicts the text. Check style last. A plan in `docs/plans/` gets the same review: check each statement about what teep does today in the code, and each statement about another plan or document at the commit that the plan cites (see [updating progress in place](docs/workflows/planning.md#updating-progress-in-place) for redacted captures and live-observation rules).
- Active implementation plans live in `docs/plans/` and follow [docs/workflows/planning.md](docs/workflows/planning.md). Before completing a plan, move all enduring rules, contracts, and limitations into their owning maintained documentation, update inbound links, and delete the completed plan from the working tree (Git history preserves it; do not create a completed-plan archive).
- The commit message explains the problem, why this change, its user-visible effect, and what a reviewer needs to verify it. The code and its comments explain how the code works. The owning reference document holds the contract. Review history and check output stay in the review and the check.
- Keep the code-review instructions in [.github/instructions](.github/instructions/) in sync with `AGENTS.md` and its security rules. When these rules change, update the matching review instructions in the same change; do not retain conflicting or weaker security requirements.
- Check documentation links, code references, and examples for accuracy. Prefer one maintained explanation with links from related documents over repeated descriptions that can diverge.

### Writing Style

Use ASD-STE100 (Simplified Technical English) as the basis for style decisions in documentation, comments, commit messages, pull request and issue drafts, and user-visible strings so security claims, code comments, and user-facing diagnostics have one unambiguous meaning: active voice, one meaning per word, no metaphors or idioms, no invented compound words.

A metaphor is allowed only when it is the externally defined name of the thing, not when it decorates a name that already exists. The word "gate" refers only to a physical fence; do not use it for checks, conditions, or enforcement. See [docs/writing_style.md](docs/writing_style.md) for documentation maintenance rules, concrete prose rules, metaphor rules, and approved terms.

### No Fallbacks or Backwards Compatibility

- NEVER weaken or bypass factor validation, unless it has been explicitly disabled via `--offline`, `--force`, or an `allow_fail` policy.
- NEVER fall back to plaintext, accept or use empty keys, or perform unauthenticated cryptography.
- NEVER send a request to an endpoint that the provider's E2EE protocol does not support while E2EE is enabled; refuse it. To use such an endpoint, the user sets `e2ee = false`, and adds `e2ee_usable` to `allow_fail` if the provider's policy enforces that factor. The request then uses TLS, which attestation binds only for a provider that uses TLS binding.
- NEVER convert an error into successful or less strictly validated behavior through a fallback path.
- NEVER add exemptions to `teeplint` or `golangci-lint` (`//nolint`) for new code.
- Tests verify contracts, not vice versa: NEVER loosen security contracts, weaken `go.mod` or CI toolchain checks, trim contract documentation to make checks pass, or special-case production code to bypass security behavior.
- To avoid carrying dead code, compatibility wrappers, or unverified downgrade paths, teep does NOT preserve backwards compatibility with retired code revisions, retired provider API versions, old config file formats, old CLI commands, or previous internal API behaviors. Supporting distinct formats that a provider actively serves in production is permitted only when each format is strictly verified with no silent downgrade between them.
