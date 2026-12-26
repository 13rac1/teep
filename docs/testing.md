# Testing Rules and Verification Harnesses

This document owns the repository-wide testing contracts for `teep` (Go standard
library `testing`, with no external test frameworks). Transport-specific
verification scenarios, provider migration coverage, and the transport regression
catalog live in [transport verification and provider migrations](transport/testing.md).

Tests verify contracts, not vice versa: never loosen security contracts, weaken
`go.mod` or CI toolchain checks, remove contract documentation to make checks
pass, or special-case production code to bypass security behavior.

## Factor Enforcement and Test Helpers

- **Production factor policy on positive paths:** Positive-path integration
  tests must use the same factor enforcement semantics as `teep verify` and
  `teep serve`, so passing tests reflect production verification policy rather
  than a weaker test-only mode. Unit and negative-path tests may select an
  explicit policy only when that policy behavior is itself under test.
- **Tests and test helpers are part of the security boundary:** Never write a
  test or helper that allows all factors to fail by default, injects broad
  `allow_fail`, forces `--force` or `--offline`, disables checks, uses mock
  verifier shortcuts, replaces a failed factor with a canned success result
  without exercising the cryptographic, attestation, or supply-chain verification
  path for the change, or special-cases the harness so `serve` and `verify`
  diverge in factor enforcement, request blocking, diagnostics, or cache
  behavior — unless a scoped test explicitly exercises that policy behavior —
  because such tests or helpers hide enforced-factor failures and create
  fail-open test coverage.
- **No package-level mutation in tests:** Never mutate package-level variables
  with temporary save-and-restore logic, even in tests without `t.Parallel()`,
  because serial execution of one test does not prevent other callers or
  goroutines from observing the mutation. Inject per-call or per-handler
  dependencies via constructor parameters, struct fields, or function arguments
  so tests can run safely with `t.Parallel()`.

## TLS, WebPKI, and Cryptographic Harnesses

- **Use TLS test servers:** Tests that exercise TLS clients or network trust
  must use a TLS test server, normally `httptest.NewTLSServer()`, so TLS
  handshakes and certificate validation run under test. Plain HTTP is permitted
  only when plaintext behavior is the subject of the test and the existing lint
  policy allows it (`teeplint` enforces a frozen `httptest.NewServer` allowlist
  that rejects plain HTTP test servers in all new test files).
- **Retain system WebPKI configuration:** When a production client must retain
  system WebPKI configuration, use `testtls.RunWithFallbackRoot` and
  `authority.NewTLSServer` (from `internal/tlsct/testtls`); never set custom
  roots or `InsecureSkipVerify` on a production transport (which weakens
  production trust configuration). `RunWithFallbackRoot` executes the test in a
  subprocess that writes a coverage profile only when the run measures coverage
  and `TEEP_TEST_CHILD_COVERDIR` names a directory; `make coverage` and
  `make coverage-full` set it and merge those profiles into `coverage.out`.
- **Exercise production cryptography:** Tests of cryptographic behavior must
  exercise the production cryptographic pathway rather than replacing it with
  plaintext or unauthenticated mocks, so production key binding, framing, and
  authentication failures remain covered.

## Evidence, Side Effects, and Concurrency Coverage

- **Allowed and forbidden paths:** Security and verification changes require
  both allowed-path and forbidden-path test evidence (including verifier and
  upstream failure behavior), because static inspection alone does not establish
  fail-closed behavior.
- **Assert absent forbidden side effects:** Fail-closed, retry, and
  failure-policy tests must assert that forbidden side effects stay absent (such
  as upstream bytes sent, unverified cache publication, or eviction of a
  replacement generation), because checking only the returned error can miss
  leaked bytes, cache poisoning, or cross-generation eviction.
- **Progress vs. stalls:** Timeout and failure-policy changes must include tests
  that distinguish slow progress from stalls and confirm unrelated concurrent
  progress continues, so timeout changes do not abort valid slow streaming or
  block unrelated clients.
- **Concurrent `-race` coverage:** Changes that manipulate shared state require
  concurrent unit and integration tests (`sync.WaitGroup` and parallel
  goroutines under `go test -race`) across multiple clients, providers, and
  models, covering cancellation, replacement, admission-time checks, and
  invalidation interleavings rather than only simultaneous successful requests,
  so concurrency races fail in tests before production.
- **Regression tests:** Add a regression test that fails without the fix for
  every code or behavioral bug fix, code-review finding, and audit finding,
  exercising the production security pathway and preserving fail-closed
  behavior.

## Scale Bounds and Regression Preservation

- **Parameterized small limits:** Exercise byte, body, and size bounds through
  small parameterized limits (KiB-scale rather than allocating multi-hundred-MiB
  payloads or files under `-race`, which multiplies memory usage and slows unit
  runs).
- **Preserve existing suites:** Preserve existing regression tests during
  refactors rather than deleting them or adding duplicate suites, so prior
  defect coverage stays intact without redundant test maintenance.
- **Keep default tests offline and secret-free:** Default unit tests must not
  depend on live external network access, and `.env`, local secret configs, and
  unredacted captures must stay untracked and out of default unit tests, keeping
  local runs deterministic and preventing credential or unredacted traffic
  leaks.

## Live Tests, Captured Fixtures, and Validation Commands

- **Live test opt-in and `-count=1`:** Any live-network test must require
  explicit opt-in via `TEEP_LIVE_TESTS` or provider API key environment
  variables (preventing accidental network calls in offline runs). Live
  `Makefile` targets pass `go test -count=1` so each invocation contacts the
  provider; use `-count=1` for direct live `go test` invocations too, because
  cached Go test successes do not establish live validation.
- **Captured fixtures:** Each provider and attestation format normally keeps one
  current offline fixture at
  `internal/integration/testdata/current/<provider>_<format>` with its capture
  date in the manifest (adding a suffixed capture only when distinct deployments
  or multi-model comparisons require separate signed evidence); a refresh
  replaces that current capture so stale duplicate fixtures do not accumulate.
  Test behavior shown only by an older capture with the smallest input that
  reproduces it, built in the test when the input is not signed material.
- **Offline fixture limits:** Offline capture or replay fixtures and
  test timeouts never qualify live fleet-wide factor enforcement or runtime
  deadlines. A replayed TLS-binding pass verifies consistency between recorded
  peer SPKI data and signed evidence, not a live handshake, WebPKI, CT, or
  possession of the peer private key; live TLS tests provide those checks.
- **Standard validation commands:**
  - `make check` before every code commit (`go vet`, `teeplint`,
    `go mod tidy -diff`, `gofmt`, `golangci-lint`, and `go test -short -race`).
  - `make integration-*-fixture` for offline provider fixture suites (no API
    keys or live network access required). Bare `make integration` runs live
    `TEEP_TESTS_LOAD_DOTENV=1` provider targets as well as fixture targets; run
    it for transport, concurrency, or major changes only when explicitly
    authorized and provider API keys are available.
  - `make reports` when finishing a plan or major feature if authorized and
    provider API keys or configs are available.
  - `make test-fuzz` when modifying attestation or strict parsers.
  - Always verify nonzero tests executed on filtered `go test -run` commands
    (`go test -run` exits 0 when no test name matches).
  - Treat provider verification failures as security outcomes to report, never
    as reasons to weaken factor policy; explicitly record external failures or
    unrun suites instead of treating an incomplete run as passing evidence.
