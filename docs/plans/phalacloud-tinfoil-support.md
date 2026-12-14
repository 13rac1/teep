# Plan: Phala Cloud Tinfoil Backend Support

- **Status:** Blocked on live RedPill gateway unknowns (not started)
- **Plan path:** `docs/plans/phalacloud-tinfoil-support.md`
- **Working branch:** TBD (record when implementation branch is created)
- **Starting baseline SHA:** TBD (record `main` SHA when implementation begins; `main` at last workflow update: `daac6ae1`)
- **Workflow references:** [AGENTS.md](../../AGENTS.md), [docs/workflows/planning.md](../workflows/planning.md), [docs/workflows/review.md](../workflows/review.md)
- **Scope:** Add Tinfoil as a third backend format behind Phala Cloud (RedPill), including attestation parsing, `ReportDataVerifier`, dynamic per-request encryptor selection, backend-format-aware inapplicable factors, and supply-chain verification.
- **Preserved security invariants:** Fail closed on every enforced validation failure; never downgrade EHBP encryption to plaintext silently; preserve TLS-1.3, WebPKI, and CT checks; document any unverified gateway TLS channel binding explicitly in `docs/attestation_gaps/` rather than hiding it (see [AGENTS.md](../../AGENTS.md)).
- **Owning documentation:** `docs/providers/phalacloud/phalacloud_support.md`, `docs/providers/tinfoil/tinfoil_support.md`, `docs/attestation_gaps/`, `docs/api_support.md`, and `README.md`.
- **Cross-plan conflict check:** `docs/plans/supply_chain_caching.md`, `docs/plans/tinfoil_endpoints.md`, and `docs/plans/mapleai_support.md` touch overlapping packages (`internal/provider/phalacloud`, `internal/provider/tinfoil`, `internal/proxy`, `internal/verify`). Reconcile against current `main` (including Phala Cloud's ACI/1 gateway mode) before editing shared packages.

## Agent handoff protocol

An incoming agent must be able to resume this plan from Git and this file alone:

1. **Reconcile checkout with this plan (read-only first):**
   ```sh
   git status
   git branch --show-current
   git log --oneline <starting-baseline-SHA>..HEAD
   ```
2. **Skip completed work:** Skip any row in `### Execution checkpoints` marked `Done` whose recorded commit SHA and validation/review evidence match the checkout. Reopen any row invalidated by later changes.
3. **Validation commands:**
   - Before every code commit: `make check`.
   - Focused tests while iterating: `go test -race ./internal/provider/phalacloud/... ./internal/provider/tinfoil/... ./internal/proxy/... ./internal/verify/...`.
   - Plan completion: `make integration` and `make reports` (requires `PHALACLOUD_API_KEY`, `TEEP_LIVE_TESTS=1`, and a live Tinfoil-backed RedPill model).
   - Documentation and cleanup verification: `git diff --check`.
4. **In-place progress discipline:** Update rows in `### Execution checkpoints` in place (`Pending`, `In progress`, `Blocked`, `Done`). Prune resolved items from `#### Open findings and next action`. Follow [docs/workflows/planning.md](../workflows/planning.md) and [docs/workflows/review.md](../workflows/review.md) for per-commit reviews, unsquashed `--fixup` tracking until the final integration boundary, broad review scope, and completed-plan cleanup.

### Execution checkpoints

| Phase or item | Target | Commit or ref | Validation | Review | Status |
| --- | --- | --- | --- | --- | --- |
| Prerequisite live investigation | Confirm RedPill routes to Tinfoil backends and preserves EHBP headers | — | Live gateway probe | N/A | Blocked |
| Pre-implementation design review | Resolve dynamic encryptor design & TLS channel binding decision | — | N/A (design) | Pending | Pending |
| Phase 1 | Parsing, `ReportDataVerifier`, inapplicable factors, supply chain & TLS binding (Code Changes 1, 2, 4, 5, 6) | — | `make check` | Pending | Pending |
| Phase 2 | Dynamic per-request encryptor selection & proxy integration (Code Change 3) | — | `make check` | Pending | Pending |
| Phase 3 | Integration tests, replay fixtures & owning documentation (`## Tests`) | — | `make check`, `make integration`, `make reports` | Pending | Pending |
| Final Integration Boundary | Phases 1–3 (`git diff <base>..HEAD` as one unit) + full fixup set | — | `make check`, `make integration`, `make reports` | Pending | Pending |
| Completed-plan cleanup & final plan-free review | Verify owning docs, delete plan, review `git diff <base>..HEAD` | — | `git diff --check` | Pending | Pending |

#### Open findings and next action

- Blocker 1: Confirm whether any live model on Phala Cloud (`tee.redpill.ai`, or legacy `api.redpill.ai`) is backed by a Tinfoil enclave today.
- Blocker 2: Confirm whether RedPill preserves `Ehbp-Encapsulated-Key` and `Ehbp-Response-Nonce` headers end-to-end.
- Next action: Run live RedPill investigation to resolve Blockers 1–2, then run the independent pre-implementation design review before starting `Phase 1`.

Extracted from `tinfoil_support.md`. Phala Cloud (RedPill) is a multi-backend
gateway. It already routes to Chutes and dstack backends. This plan covers
adding Tinfoil as a third backend format.

## Current State

- `formatdetect.Detect` already identifies Tinfoil responses (`"format"` key).
- `phalacloud.ParseAttestationResponse` returns an explicit error:
  `"phalacloud: tinfoil attestation format not yet supported"`.
- Phala provider has no `Encryptor` set — E2EE is disabled.
- `multi.Verifier` only has `FormatDstack`; no Tinfoil verifier registered.
- `inapplicableForProvider("phalacloud")` returns `DefaultInapplicable`, which
  is wrong for Tinfoil backends (different inapplicable set).

## Code Changes (Mapped to Implementation Phases)

- **Phase 1 (Attestation parsing, verification, factors, supply chain, and TLS binding):** Items `1`, `2`, `4`, `5`, and `6` below, with unit tests and updates to `docs/providers/phalacloud/phalacloud_support.md` and `docs/attestation_gaps/`.
- **Phase 2 (Dynamic per-request encryptor selection):** Item `3` below (`internal/proxy/`), with unit and concurrency tests and updates to `docs/api_support.md` and `docs/providers/tinfoil/tinfoil_support.md`.
- **Phase 3 (Integration tests and owning docs):** Replay and live integration coverage in `## Tests` below plus final updates to `README.md` and owning provider/gap docs.

### 1. Attestation parsing (`phalacloud/phalacloud.go`)

Replace the `FormatTinfoil` error branch in `ParseAttestationResponse` with
delegation to Tinfoil's V3 parser. Requires importing the tinfoil provider
package or a shared parsing function.

```
case attestation.FormatTinfoil:
    return nil, errors.New("...not yet supported")
```
becomes delegation to `tinfoil.ParseV3Response(ctx, body)` or equivalent.

### 2. ReportDataVerifier (`proxy.go` ~line 740)

Add Tinfoil to Phala's `multi.Verifier`:

```go
p.ReportDataVerifier = multi.Verifier{
    Verifiers: map[attestation.BackendFormat]provider.ReportDataVerifier{
        attestation.FormatDstack:  venice.ReportDataVerifier{},
        attestation.FormatTinfoil: tinfoil.ReportDataVerifier{},
    },
}
```

### 3. Encryptor (`proxy.go` ~line 722)

Phala currently has no `Encryptor`. Tinfoil backends require EHBP encryption.
Chutes/dstack backends through Phala do not use E2EE.

The same Phala provider instance can route to different backend types depending
on the model, so the encryptor selection must be **dynamic per-request** based
on the backend format detected during attestation. This does not fit the
current static `p.Encryptor` field.

Options:
- A multi-format encryptor that dispatches based on `BackendFormat` in the
  cached attestation result (parallel to `multi.Verifier`).
- Backend-aware request path that selects EHBP vs plaintext after attestation.

### 4. Inapplicable factors (`proxy.go` ~line 1035)

`inapplicableForProvider("phalacloud")` returns `DefaultInapplicable`. When the
backend is Tinfoil, the inapplicable set is different (e.g., `compose_binding`,
`nvidia_nonce_client_bound` are inapplicable; `sigstore_code_verified`,
`tee_measurement` are applicable).

This must become backend-format-aware, like the ReportDataVerifier already is.

### 5. Supply chain verification (`proxy.go` ~line 745)

Tinfoil backends need an effective Sigstore repository from the immutable
route snapshot for code measurement verification. The repo
depends on whether the Tinfoil backend is cloud-routed
(`tinfoilsh/confidential-model-router`) or direct (per-model repo via
`tinfoil.RepoForModel`).

### 6. TLS channel binding (see Unknowns)

The Tinfoil attester verifies the live TLS peer SPKI against the enclave's
`report_data.tls_key_fp`. When attestation is fetched through Phala's gateway,
the TLS peer is Phala, not the Tinfoil enclave. The check is guarded
(`peerSPKI != "" && tls_key_fp != ""`) so it degrades to a skip rather than a
hard failure, but the security property is lost.

## Unknowns

### Does Phala's RedPill gateway preserve EHBP headers?

EHBP requires two custom headers:
- Request: `Ehbp-Encapsulated-Key` (64 hex chars)
- Response: `Ehbp-Response-Nonce` (64 hex chars)

If RedPill strips unknown headers, EHBP E2EE through Phala is impossible
regardless of code changes. This must be tested against the live gateway
before any implementation work.

### Does RedPill actually route to Tinfoil backends today?

The format detection suggests it does (or will), but we have not confirmed
that any model on `api.redpill.ai` is backed by a Tinfoil enclave. Without a
live test target, this work cannot be validated end-to-end.

### TLS channel binding through the gateway

When the proxy fetches attestation from Phala, the TLS peer certificate is
Phala's, not the Tinfoil enclave's. The enclave's `tls_key_fp` will not match.
Options:
1. Accept the degradation — attestation verifies the quote and Sigstore chain,
   but not the live TLS channel to the enclave.
2. Fetch attestation directly from the Tinfoil enclave (bypass Phala for
   attestation only) — requires knowing the enclave's domain, which may not
   be discoverable through RedPill.
3. Have RedPill forward the enclave's TLS certificate info in the attestation
   response — requires RedPill cooperation.

### Dynamic encryptor selection

The current provider model assumes one encryptor per provider. Phala routing
to multiple backend types means the encryptor must vary per-request. This is
the most significant architectural change and may affect the proxy's request
lifecycle.

## Tests

- Parse Tinfoil V3 attestation through `phalacloud.ParseAttestationResponse`.
- Verify `multi.Verifier` dispatches to `tinfoil.ReportDataVerifier` for
  Tinfoil-format responses.
- Verify inapplicable factors are correct for Tinfoil-behind-Phala.
- Integration test (requires live Tinfoil-backed model on RedPill):
  - Plaintext request/response through Phala to Tinfoil backend.
  - EHBP E2EE request/response (if headers are preserved).
  - Attestation report with correct factor evaluations.

## Final Integration Boundary and Cleanup

- **Scope:** `Phases 1–3` examined together as `git diff <base>..HEAD` (including all unsquashed `--fixup` commits), satisfying the whole-changeset review loop when no subsequent non-plan edits occur per [docs/workflows/planning.md](../workflows/planning.md).
- **Required evidence:** Passing `make check`, `make integration` (`PHALACLOUD_API_KEY`, `TEEP_LIVE_TESTS=1`), `make reports`, `git diff --check`, and completed per-commit reviews.
- **Exit criteria:** Follow [docs/workflows/planning.md](../workflows/planning.md) and [docs/workflows/review.md](../workflows/review.md): integration-boundary review converges with zero unresolved material findings (under the 3-review-round limit); if any `--fixup` commits exist, squash them into their introducing phase commits, verify `git diff <pre-squash-HEAD> HEAD` is empty, rerun invalidated checks, and complete the post-squash review; after user review rounds, confirm all enduring contracts and gaps live in `docs/providers/phalacloud/phalacloud_support.md`, `docs/providers/tinfoil/tinfoil_support.md`, `docs/attestation_gaps/`, `docs/api_support.md`, and `README.md`, delete this completed plan from `docs/plans/`, and run a fresh final plan-free combined diff review.
