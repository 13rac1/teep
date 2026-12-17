# Plan: Venice Provider Upgrade, ACI/1 Hardening, and Authorization Store Migration

- **Status:** Design review complete (ready to start Phase 1)
- **Plan path:** `docs/plans/venice_upgrade.md`
- **Working branch:** `venice_upgrade_plan`
- **Starting baseline SHA:** `ab16b235849994c5d8be0db4a012a6c817a70060` (`main`, including PR #288 and PR #271)
- **Workflow references:** [AGENTS.md](../../AGENTS.md), [docs/workflows/planning.md](../workflows/planning.md), [docs/workflows/review.md](../workflows/review.md)
- **User intent and scope:** Upgrade `teep`'s Venice (`venice`) provider support to match Venice's live `dstack` and `aci/1` deployments, close open Venice- and ACI/1-related bugs in isolated commits, migrate Venice onto `teep`'s `authorizationStore` for long-lived authorization reuse and bounded `429` handling, prepare E2EE v2.1 and canonical ACI/1 support for Venice's upcoming rollout, and publish a complete Venice provider reference document.
- **Preserved security invariants:** Fail closed on every enforced validation failure; never downgrade E2EE to plaintext or accept unauthenticated encryption keys; never select E2EE v2.1 from unquoted `service_capabilities` or fall back silently to v2; never route a TLS-binding provider over an unpinned client when its transport identity is missing; never accept an unverified gateway image, mismatched KMS root/app-ID pair, or unverified Rekor entry; never admit an unbound plaintext route (`e2ee = false` without TLS-SPKI binding) into `authorizationStore`; preserve TLS 1.3, system WebPKI, and Certificate Transparency validation on every outbound request; never bypass `allow_fail` rules (moving any factor from allowed to enforced remains a separate PR with live fleet evidence per [AGENTS.md](../../AGENTS.md#enforcement-and-allow_fail)).
- **Owning documentation (updated alongside each phase that changes behavior):** `docs/providers/venice/venice_support.md` (new, created in Phase 1 and updated in each subsequent phase), [docs/attestation_gaps/aci_gateway.md](../attestation_gaps/aci_gateway.md), [docs/api_support.md](../api_support.md), [docs/transport/README.md](../transport/README.md), [docs/transport/retries.md](../transport/retries.md), [docs/transport/testing.md](../transport/testing.md), [docs/measurement_allowlists.md](../measurement_allowlists.md), [README.md](../../README.md), and [README_ADVANCED.md](../../README_ADVANCED.md).
- **Cross-plan conflict check:**
  - [docs/plans/phalacloud-tinfoil-support.md](phalacloud-tinfoil-support.md) touches dynamic per-request encryptor selection in `internal/proxy/` and `internal/verify/`. Reconcile Phase 4's per-format encryptor selection with that plan before editing shared provider interfaces.
  - [docs/plans/supply_chain_caching.md](supply_chain_caching.md) touches `internal/attestation/` (`rekor.go`, `report.go`, `compose_manager.go`, `gateway_template.go`). Reconcile Phases 2–3 against any landed supply-chain caching changes before starting.
  - [docs/plans/tinfoil_endpoints.md](tinfoil_endpoints.md) and [docs/plans/mapleai_support.md](mapleai_support.md) touch `internal/proxy/` and provider registration; no direct conflict with Venice-specific files, but rebase on `main` after PR #263 merges.

## Agent handoff protocol

An incoming agent must be able to resume this plan from Git and this file alone:

1. **Reconcile checkout with this plan (read-only first):**
   ```sh
   git status
   git branch --show-current
   git log --oneline ab16b235849994c5d8be0db4a012a6c817a70060..HEAD
   ```
2. **Skip completed work:** Skip any row in `### Execution checkpoints` marked `Done` whose recorded commit SHA and validation/review evidence match the checkout. Reopen any row invalidated by later changes or rebases.
3. **Validation commands:**
   - Before every code commit: `make check`.
   - Focused tests while iterating:
     ```sh
     go test -race ./internal/provider/venice/... ./internal/provider/aci/... ./internal/provider/nearparse/... ./internal/attestation/... ./internal/e2ee/... ./internal/proxy/... ./internal/verify/...
     ```
   - Replay integration tests (no API key required):
     ```sh
     go test -race ./internal/integration/... -run 'Test.*Venice|Test.*ACI|Test.*Gateway'
     ```
   - Full integration and reports (requires `VENICE_API_KEY` from `.env`, plus `TEEP_LIVE_TESTS=1` for live tests):
     `make integration` and `make reports`.
   - Documentation and cleanup verification: `git diff --check`.
4. **In-place progress discipline:** Update rows in `### Execution checkpoints` in place (`Pending`, `In progress`, `Blocked`, `Done`). Prune resolved items from `#### Open findings and next action`. Follow [docs/workflows/planning.md](../workflows/planning.md) and [docs/workflows/review.md](../workflows/review.md) for per-commit reviews, unsquashed `--fixup` tracking until each integration boundary, broad review scope, and completed-plan cleanup.

### Execution checkpoints

| Phase or item | Target | Commit or ref | Validation | Review | Status |
| --- | --- | --- | --- | --- | --- |
| Pre-implementation design review | Plan accuracy, scope, PR dependencies, and phase boundaries | `669746e8` | `git diff --check` | Round 1–2 and PR #293 recheck clean | Done |
| Phase 1 | Venice live schema parity, `compose_manager_*` on Venice `near-ai` dstack, and measurement/fixture refresh | — | `make check`, Venice replay tests | Pending | Pending |
| Phase 2 | ACI/1 gateway hardening and shared fixes (#275, #276, #277, #155, #278, bounded `429`/`Retry-After`, generic E2EE v2.1 — isolated commits) | — | `make check` | Pending | Pending |
| Phase 3 | ACI gateway compose rule fixes and `GatewaySources` integration tests (#281, #282, #284, #285, #286, #287 — one commit per issue) | — | `make check` | Pending | Pending |
| Intermediate Integration Boundary 1 | Phases 1–3 (`git diff <base>..HEAD`) + full fixup set | — | `make check`, `make integration` | Pending | Pending |
| Planned pause: PR #263 rebase | Rebase on `main` after #263 merges; confirm Venice meeting outcomes | — | `make check` | N/A | Pending |
| Phase 4 | Key-bound `AuthorizationScope` for `authorizationStore`, per-format encryptor dispatch, and Venice key-rejection contract (3 isolated commits) | — | `make check` | Pending | Pending |
| Phase 5 | Canonical ACI/1 Venice support (sessions, `aci_session_ids`, E2EE v2.1, receipts) + final `docs/providers/venice/venice_support.md` pass | — | `make check`, `make integration` | Pending | Pending |
| Final Integration Boundary | Phases 4–5 and net combined diff (`git diff <base>..HEAD`) + full fixup set | — | `make check`, `make integration`, `make reports` | Pending | Pending |
| Completed-plan cleanup & final plan-free review | Verify owning docs, delete `docs/plans/venice_upgrade.md`, review `git diff <base>..HEAD` | — | `git diff --check` | Pending | Pending |

#### Open findings and next action

- Next action: Begin Phase 1 (Venice live schema parity, quote-bound `compose_manager_*` verification, and measurement/fixture refresh).
- External dependency (Phase 5): Venice meeting postponed to next week; confirm Venice's timeline for forwarding E2EE v2.1 headers, canonical `/v1/aci/attestation`, `attested_sessions`, and end-user receipts before implementing Phase 5 (generic E2EE v2.1 in `internal/e2ee/` moved into Phase 2 and has no Venice dependency).
- Open PR dependencies: Coordinate with PR #261 in Phase 2; wait for PR #263 before Phase 4.

---

## Issues Closed and Open PR Dependencies

### Open issues closed by this plan (one isolated commit per issue)

| Issue | Title | Phase |
| --- | --- | --- |
| [#275](https://github.com/13rac1/teep/issues/275) | ACI/1: teep does not check which images the gateway runs | Phase 2 |
| [#276](https://github.com/13rac1/teep/issues/276) | ACI/1: key custody accepts any listed KMS root with any listed gateway app id | Phase 2 |
| [#277](https://github.com/13rac1/teep/issues/277) | `build_transparency_log` depends on the order of the Rekor answer and accepts any GitHub signer for an unlisted image | Phase 2 |
| [#155](https://github.com/13rac1/teep/issues/155) | A single unreachable Proof of Cloud signer fails the whole check, and the report names only that peer | Phase 2 |
| [#278](https://github.com/13rac1/teep/issues/278) | `serve` sends the first request before `e2ee_usable` and `aci_receipt_verified` are decided | Phase 2 |
| [#281](https://github.com/13rac1/teep/issues/281) | ACI gateway compose rule: an unlisted MRSEAM passes `gateway_compose_binding` | Phase 3 |
| [#282](https://github.com/13rac1/teep/issues/282) | ACI gateway compose rule: concurrent first checks of one commit each send both GitHub requests | Phase 3 |
| [#284](https://github.com/13rac1/teep/issues/284) | ACI gateway compose rule: the default branch check asks GitHub for `HEAD` | Phase 3 |
| [#285](https://github.com/13rac1/teep/issues/285) | ACI gateway compose rule: the compare answer from an old minimum commit is over 1 MiB | Phase 3 |
| [#286](https://github.com/13rac1/teep/issues/286) | ACI gateway compose rule: a 403 that is not a rate limit blocks every commit for one minute | Phase 3 |
| [#287](https://github.com/13rac1/teep/issues/287) | ACI gateway compose rule: no integration test covers the `GatewaySources` caches | Phase 3 |

### Partially addressed or excluded issues

- **[#131](https://github.com/13rac1/teep/issues/131) (*Proper TLS connection reuse for all providers that support it*):** Partially addressed for Venice in Phase 4 (migrating Venice to `authorizationStore` while keeping `HTTP/2.0` pooled transport). Full closure depends on Chutes and NanoGPT.
- **[#162](https://github.com/13rac1/teep/issues/162) (*`attestAndCache` does not coalesce concurrent attestation fetches*):** Already resolved on `main` by `loadReport` / `awaitSharedReport` in `internal/proxy/report_verification.go` (`s.reportFlight.DoChan`). Close #162 directly on GitHub after verifying existing concurrency tests; do not re-implement it here.
- **[#151](https://github.com/13rac1/teep/issues/151) (*Move the key-rejection contract into provider data and remove the per-provider name switches*):** Covered by open PR [#263](https://github.com/13rac1/teep/pull/263); do not duplicate.
- **[#160](https://github.com/13rac1/teep/issues/160) (*Venice ecosystem: let's talk*):** External coordination thread with Venice; stays open until Venice confirms roadmap items (expected-format pins, E2EE v2.1 relay, canonical ACI/1, standing CI key).
- **[#283](https://github.com/13rac1/teep/issues/283) (*Factor proposal: fail when an attested dstack compose installs root SSH keys from the host*):** Out of scope for this plan (a new cross-provider factor proposal). Note: live probe of `e2ee-qwen-2-5-7b-p` on 2026-12-11 (`dstack-0.5.15`, to be captured into `internal/integration/testdata/` in Phase 1) showed `app_compose.pre_launch_script` is now empty, though earlier fixtures and Phala model CVMs still motivate #283.

### Open PRs to wait for or coordinate with

| Open PR | Author | Overlap | Action |
| --- | --- | --- | --- |
| [#263](https://github.com/13rac1/teep/pull/263) + [#228](https://github.com/13rac1/teep/pull/228) | `ai-13rac1` | Single provider registry and capability-based dispatch across `internal/proxy/`, `internal/verify/`, and `internal/provider/` | **Wait before Phase 4** (rebase `venice_upgrade_plan` on `main` after #263 merges) |
| [#261](https://github.com/13rac1/teep/pull/261) | `amiller` | Resolves `nearaidev/compose-manager-launcher` platform manifest pin to its signed OCI index for NEAR and Venice `dstack` | **Coordinate in Phase 2** (`internal/attestation/rekor.go` and `report.go`); do not duplicate manifest-to-index resolution |
| [#190](https://github.com/13rac1/teep/pull/190) | `ai-13rac1` | Plan for signed allowlist updates through Sigstore | **Design reference only**; do not invent a competing allowlist update mechanism |

*(Note: PR #288 and PR #271 — which added gateway MRTD `20038376…` to `dstack_defaults.go` — are included in the `ab16b235` baseline.)*

---

## Current Behavior vs. Proposed Behavior

### What `teep` does today (verified against code at `ab16b235`, committed fixtures, and live probes on 2026-12-11)

1. **Endpoints and E2EE:**
   - Venice supports only `/v1/chat/completions` → `/api/v1/chat/completions` and `/api/v1/models` ([internal/proxy/proxy.go](../../internal/proxy/proxy.go), [internal/provider/venice/models.go](../../internal/provider/venice/models.go)).
   - Venice uses custom field-level E2EE (`secp256k1` ECDH + AES-256-GCM with `X-Venice-TEE-*` headers) in [internal/provider/venice/e2ee.go](../../internal/provider/venice/e2ee.go), encrypting only `messages[].content` and `choices[].delta.content`. `VENICE_API_KEY` defaults `E2EE` to `true` (`applyAPIKeyEnv` in [internal/config/config.go](../../internal/config/config.go)); TOML `[providers.venice]` leaves `E2EE` `false` unless `e2ee = true` is set.
   - `api.venice.ai` already negotiates `HTTP/2.0` (via Cloudflare) on both attestation and chat completions through `tlsct.NewPooledTransport()`.
2. **Venice catalog and attestation schema drift:**
   - Committed fixture `internal/integration/testdata/current/venice_dstack` (2026-11-13) already shows `response_schema` failing with unknown fields `["compose_manager_attestation" "gpu_evidence_omitted" "ohttp_attestation" "ohttp_key_config"]` and missing fields `["quote" "vm_config"]` because [internal/provider/venice/venice.go](../../internal/provider/venice/venice.go) does not declare the new fields and marks `quote`/`vm_config` without `,omitempty`.
   - Live probes on 2026-12-11 (not committed here per [planning.md](../workflows/planning.md); fresh captures will be added in Phase 1) showed 10 TEE/E2EE models (`5` `phala` ACI/1 `-p` models and `5` `near-ai` `dstack` models), with all 5 `-p` models now returning `nvidia_payload` (`gpu_evidence_omitted: false`), `service_capabilities.supported_e2ee_versions: ["2", "2.1"]`, `service_capabilities.tee_only: true`, `attestation.source_provenance.build_output_sha256`, and an empty `app_compose.pre_launch_script`, plus HTTP `429` after 10 attestation requests in ~35 s.
   - `VerifyComposeManager` ([internal/attestation/compose_manager.go](../../internal/attestation/compose_manager.go)) and `composeManagerPending` ([internal/attestation/report.go](../../internal/attestation/report.go)) check `raw.BackendFormat != FormatNear`, so `compose_manager_quote`, `compose_manager_tcb`, and `compose_manager_actions` report `NotApplicable` on Venice even though Venice's `near-ai` models send `compose_manager_attestation`.
3. **Transport, caching, and rate limiting:**
   - `attestAndCache` calls `loadReport` ([internal/proxy/report_verification.go](../../internal/proxy/report_verification.go)), which already coalesces concurrent cache misses via `s.reportFlight.DoChan` (closing the gap described in #162).
   - However, Venice still uses the legacy 1-hour `AttestationCacheTTL` report cache instead of `authorizationStore`, because `endpointHandler` / `handleReport` ([internal/proxy/proxy.go](../../internal/proxy/proxy.go):1988, 2018, 3445; with `TLSBound`-only checks at `:1175`, `:1694`, and `:3437`), `handleAuthorizedEndpoint` / `authorizedAttempt` ([internal/proxy/authorized_inference.go](../../internal/proxy/authorized_inference.go)), `handleExploreAttest` / `loopbackInfer` ([internal/proxy/explore.go](../../internal/proxy/explore.go):106, 205, 260; with `TLSBound`-only `Pinned` at `:55`), the `teep verify` reads of `prov.UsesTLSBinding`, which `registry.New` sets (`Run`, `runEvidence`, `report` and `evidenceE2EEOutcome` in [internal/verify/verify.go](../../internal/verify/verify.go), and `testStandaloneInference` in [internal/verify/tls_inference.go](../../internal/verify/tls_inference.go)), and `newAuthorization` ([internal/proxy/authorization.go](../../internal/proxy/authorization.go)) require `prov.UsesTLSBinding` and a hardware-bound `TransportIdentity` matching `api.venice.ai`.
   - `s.negCache` records HTTP `429` attestation failures without honoring `Retry-After`.
4. **Shared ACI/1 and supply-chain gaps:**
   - Gateway image repos in `aci.GatewayImages()` are not enforced on ACI/1 (`#275`): `checkComponentRepoPolicy` returns early on `len(in.ImageRepos) == 0`, and `component_recognition` is waived in `ACIDefaultAllowFail`.
   - At the baseline, `gatewayKMSRootAllow` and `gatewayAppIDAllow` in [internal/provider/aci/keyset.go](../../internal/provider/aci/keyset.go) were two independent slices (`#276`). They are now the pairs of `gatewayIdentityAllow`, and `verifyKeyCustody` accepts a root only with an app ID of its own pair.
   - `build_transparency_log` takes the first Rekor entry with a Fulcio certificate and accepts any GitHub Actions signer for unlisted images (`#277`).
   - Proof of Cloud (`PoCClient.CheckQuote`) fails the entire check when one trust-server peer has an expired cert and reports only that peer (`#155`).
   - `GatewaySources` and `gateway_compose_template_allow` in [internal/attestation/gateway_template.go](../../internal/attestation/gateway_template.go) have six tracked edge cases and missing integration tests (`#281`, `#282`, `#284`, `#285`, `#286`, `#287`).
   - `teep serve` sends the first request before deferred `e2ee_usable` and `aci_receipt_verified` are decided (`#278`).

### Proposed behavior

- **Schema and verification parity:** Parse all live Venice `dstack` and `aci/1` fields cleanly (reusing `nearparse` types and `,omitempty` optionality), require `compose_manager_*` verification via one shared predicate over `RawAttestation` and `ComposeBinding`, and refresh reproduced RTMR1–2 allowlists and replay fixtures.
- **ACI/1 and shared verifier hardening:** Fix `#275`, `#276`, `#277`, `#155`, `#278`, `#281`, `#282`, `#284`, `#285`, `#286`, and `#287` with regression tests in one isolated commit per issue; add generic E2EE v2.1 client support selected from the hardware-bound keyset (never from unquoted `service_capabilities`).
- **Key-bound `authorizationStore` admission:** Introduce an explicit `AuthorizationScope` capability (`TLSBound` vs. `KeyBound`) instead of overloading `UsesTLSBinding`, with bounded `Retry-After` handling, explicit lifetimes, and explicit key-rejection invalidation.
- **Documentation:** Create `docs/providers/venice/venice_support.md` in Phase 1 and update all owning documents in the same phase that changes each behavior.

---

## Ordered Phases and Commit Boundaries

### Phase 1: Venice live schema parity, compose-manager verification, fixture refresh, and initial Venice doc

- **Open PR dependencies:** None (baseline `ab16b235` already includes PR #288 and PR #271, including gateway MRTD `20038376…` in `dstack_defaults.go`).
- **Commit boundary:** One commit for Venice `dstack` + `aci/1` schema parsing, `compose_manager_*` support on Venice `near-ai` models, refreshed fixtures, and initial owning documentation.
- **Changes:**
  1. In `internal/provider/venice/venice.go`:
     - Reuse `nearparse.ComposeManagerAttestation` and `nearparse.OHTTP` from `internal/provider/nearparse/auxiliary.go` (compliant with `teeplint`'s ban on `json.RawMessage`, preserving action-count bounds and `.UnknownFields("venice")` propagation), and add `OHTTPKeyConfig *string` (`json:"ohttp_key_config,omitempty"`, matching `internal/provider/nearparse/model.go`) and `GPUEvidenceOmitted *bool` (`json:"gpu_evidence_omitted,omitempty"`).
     - Add `,omitempty` to the unused duplicate top-level fields (`Quote`, `VMConfig`, `DupSigningKey`, `RequestNonce` — parsed only to silence `jsonstrict` and never read by `parseDstack`, which reads required `IntelQuote`, `Info.VMConfig`, `SigningKey`, and `Nonce`). Add unit tests verifying that omitting the 4 duplicate fields produces zero missing-field warnings while omitting required `intel_quote`, `signing_public_key`, or `nonce` still fails closed.
     - Propagate `ComposeManagerAttestation` into `attestation.RawAttestation`.
  2. In `internal/provider/aci/aci.go`:
     - Add `,omitempty` optional fields `GPUEvidenceOmitted *bool` on the compatibility response, `TeeOnly *bool` on `aciServiceCaps`, and `BuildOutputSHA256 *string` on `aciSourceProvenance`. The `,omitempty` tag is required because `aciServiceCaps` and `aciSourceProvenance` are shared with `aciCanonicalReport`, where `ParseCanonical` (`internal/provider/aci/canonical.go`) fails closed on any missing field.
     - Update `internal/provider/aci/image_provenance_test.go`, which currently asserts `build_output_sha256` is reported as unknown.
  3. In `internal/attestation/compose_manager.go` and `internal/attestation/report.go`:
     - Define one shared predicate `RequiresComposeManager(raw *RawAttestation, composeBinding *ComposeBindingResult) bool` used by both `VerifyComposeManager` (updating its doc comment from "It returns nil for every other backend format") and `composeManagerPending`, returning `true` whenever: (a) `raw.BackendFormat == FormatNear`, (b) `len(raw.ComposeManagerAttestation) > 0`, or (c) `composeBinding != nil && composeBinding.Verified` and the quote-bound `app_compose` runs `nearaidev/compose-manager-launcher`.
     - If `compose_binding` is waived/failed (so `composeBinding.Verified == false`), `app_compose` is unauthenticated; condition (b) still catches any present `compose_manager_attestation` and condition (a) still catches `FormatNear`, while waiving `compose_binding` itself remains an explicit policy weakening.
     - Scope note: within a `dstack` response, this prevents silently dropping `compose_manager_attestation`; a provider can still downgrade a `dstack` model to a genuine `aci/1` report (the format downgrade gap recorded in [aci_gateway.md](../attestation_gaps/aci_gateway.md), which requires a per-model expected-format pin tracked under #160).
     - Add `FactorCMActions` to `VeniceDefaultAllowFail` under the `AGENTS.md` waiver rule (the same reason as `NearcloudDefaultAllowFail` / `NeardirectDefaultAllowFail`: NEAR's `compose_manager_actions` fails on live hosts whose action logs build images in-CVM or pin images by tag; see [near_compose_manager.md](../attestation_gaps/near_compose_manager.md)), keeping `FactorCMQuote` and `FactorCMTCB` enforced. Update `internal/attestation/report_test.go` (`VeniceDefaultAllowFail` equality assertion).
  4. In `internal/provider/venice/policy.go`:
     - Reproduce Venice RTMR1 and RTMR2 from the official non-dev `Dstack-TEE/meta-dstack` release using `dstack-mr measure` (`is_dev: false`, per [docs/measurement_allowlists.md](../measurement_allowlists.md)) before updating `DefaultMeasurementPolicy()`; leave RTMR0 hardware-specific values in `allow_fail` without adding unverified observed values.
  5. Refresh Venice replay fixtures in `internal/integration/testdata/` (keeping `venice_aci_2` as a historical `gpu_evidence_omitted: true` fixture alongside fresh live `dstack` and `aci/1` captures) and update unit tests in `internal/provider/venice/` and `internal/provider/aci/`.
  6. **Owning docs (in this commit):** Create `docs/providers/venice/venice_support.md` (modeled on [tinfoil_support.md](../providers/tinfoil/tinfoil_support.md)), update [docs/attestation_gaps/aci_gateway.md](../attestation_gaps/aci_gateway.md) with the refreshed live captures (`nvidia_payload` present, empty `pre_launch_script`, `tee_only: true`, E2EE v2.1 advertised), and update [docs/measurement_allowlists.md](../measurement_allowlists.md).
- **Acceptance checks:** `make check`; Venice and ACI replay tests pass; live `teep verify venice` reports zero unknown/missing `response_schema` fields on both `e2ee-glm-5-3-flash` and `e2ee-qwen-2-5-7b-p`.

### Phase 2: ACI/1 gateway hardening, shared verifier fixes, bounded `429` backoff, and generic E2EE v2.1 (#275, #276, #277, #155, #278)

- **Open PR dependencies:** Coordinate with PR [#261](https://github.com/13rac1/teep/pull/261) on `internal/attestation/rekor.go` and `report.go`. None of these commits depend on PR #263.
- **Commit boundary:** Seven isolated commits (one per issue or independent capability, each with failing-without-fix unit tests and owning doc updates):
  1. **Fix #275 (`internal/attestation/report.go`, `internal/provider/aci/policy.go`):** Check gateway compose images against `aci.GatewayImages()` inside an **enforced gateway factor** (`gateway_compose_binding` or a dedicated enforced gateway-image factor), **not** inside `component_recognition` (which is waived in `ACIDefaultAllowFail` and must stay `Fail` when `len(in.ImageRepos) == 0` so it never passes on other evidence). Update [aci_gateway.md](../attestation_gaps/aci_gateway.md) and [README_ADVANCED.md](../../README_ADVANCED.md).
  2. **#276 (`internal/provider/aci/keyset.go`):** The pairs are done (`gatewayIdentityAllow`, checked in `verifyKeyCustody`). What remains is to drop the unverified `2026-08-25` legacy pair if no live deployment uses it, and to update [aci_gateway.md](../attestation_gaps/aci_gateway.md).
  3. **Fix #277 (`internal/attestation/rekor.go`, `internal/attestation/report.go`):** Make `build_transparency_log` independent of Rekor entry ordering and refuse arbitrary GitHub Actions signers for unlisted images.
  4. **Fix #155 (`internal/attestation/poc.go`, `internal/attestation/report.go`):** Report per-peer Proof of Cloud outcomes clearly when one signer is unreachable or has an expired certificate, and define quorum/failure reporting so an operator can distinguish a one-peer outage from an unregistered CPU.
  5. **Fix #278 (`internal/proxy/`):** Decide `e2ee_usable` and `aci_receipt_verified` before sending user inference traffic when those factors are enforced in `teep serve` (via a bounded, non-user probe on initial authorization acquisition), with regression tests proving user prompts are never sent before enforced deferred factors pass. Update [docs/transport/README.md](../transport/README.md).
  6. **Bounded `429` / `Retry-After` handling (`internal/proxy/`):** Honor `Retry-After` on HTTP `429` attestation responses with explicit lower and upper bounds (for example, min `1s`, max `negativeCacheTTL`) so an untrusted relay can neither disable cooldown nor block a model indefinitely, keyed per `EvidenceScope().SingleflightKey()` (matching `negative` in `internal/proxy/authorized_route.go:72-76`). Update [docs/transport/retries.md](../transport/retries.md).
  7. **Generic ACI E2EE v2.1 (`internal/e2ee/`, `internal/provider/aci/`):** Implement E2EE v2.1 (binding client reply key and clear fields per `private-ai-gateway` `spec/e2ee-v2.md`). Select v2.1 **only from the hardware-bound `workload_keyset` or a fixed provider requirement (refusing fallback to v2)** — never from unquoted `service_capabilities.supported_e2ee_versions`. Add a negative test that strips `"2.1"` from `service_capabilities` and verifies v2.1 is still required/used without falling back to v2, plus tests covering tool calls and reasoning fields (verifying no regression of #240). Update [docs/api_support.md](../api_support.md) and [aci_gateway.md](../attestation_gaps/aci_gateway.md).
- **Acceptance checks:** `make check`; failing-without-fix unit tests for every commit.

### Phase 3: ACI gateway compose rule fixes and integration tests (#281, #282, #284, #285, #286, #287)

- **Open PR dependencies:** None (reconcile against [docs/plans/supply_chain_caching.md](supply_chain_caching.md) if any commits landed).
- **Commit boundary:** Six isolated commits — strictly **one commit per issue** — in `internal/attestation/gateway_template.go`, `internal/integration/`, and owning docs ([docs/measurement_allowlists.md](../measurement_allowlists.md), [docs/attestation_gaps/aci_gateway.md](../attestation_gaps/aci_gateway.md)):
  1. **Fix #281:** Require `MRSEAM` membership in `checkGatewayOS` / `gateway_compose_binding` when `gateway_compose_template_allow` is configured.
  2. **Fix #282:** Coalesce concurrent first checks of the same `(repo, minimum, commit)` in `GatewaySources.checkPublished` via singleflight running under a **bounded server-owned context** (per `AGENTS.md`: one client's cancellation must not cancel verification needed by another client).
  3. **Fix #284:** Use an explicit branch ref (`refs/heads/<branch>`) rather than `"HEAD"` in `checkPublished`, taking the branch name from verifier gateway policy configuration (defaulting to `"main"`, never from the untrusted or attested compose).
  4. **Fix #285:** Replace the oversized `compare/<min>...<commit>` response (>1 MiB when `gateway_min_commit` is old) with a bounded query that **preserves the ancestry check** (for example, GitHub's GraphQL `repository.object.history` or compare status check without file patches, rejecting any commit whose ancestry from `gateway_min_commit` on the configured branch cannot be proved — never a bare commit-existence lookup).
  5. **Fix #286:** Distinguish true GitHub rate-limit responses (`429`, or `403` with `x-ratelimit-remaining: 0` or `Retry-After`) from non-rate-limit `403` responses in `rateLimitRetryAt`.
  6. **Fix #287:** Add integration tests configuring `gateway_compose_template_allow` to exercise `GatewaySources` caches (confirmed commits, refusals, rate-limit block, and concurrent callers under `-race`).
- **Acceptance checks:** `make check`; new `GatewaySources` unit and integration tests pass under `-race`.

### Intermediate Integration Boundary 1 (Phases 1–3)

- **Scope:** Accumulated commits from Phases 1–3 and all unsquashed `--fixup` commits.
- **Required evidence:** `make check`, `make integration`, and a fresh independent boundary review over the full diff and call chains per [docs/workflows/review.md](../workflows/review.md).
- **Exit criteria:** Zero unresolved material findings; `--fixup` commits squashed into their introducing commits with empty `git diff <pre-squash-HEAD> HEAD` tree parity; post-squash review clean (if fixups existed); checkpoint table updated with final SHAs.

### Planned pause: Rebase on PR #263

- Wait for PR [#263](https://github.com/13rac1/teep/pull/263) (+ [#228](https://github.com/13rac1/teep/pull/228), single provider registry and capability-based dispatch) to merge into `main`, then rebase `venice_upgrade_plan` onto `main` so Phase 4 builds on the new registry rather than duplicating provider-name switches.
- Incorporate answers from the postponed Venice meeting (E2EE v2.1 relay timeline, canonical `/v1/aci/attestation`, `attested_sessions`, end-user receipts, and `near-ai` roadmap) into Phase 5 before starting it.

### Phase 4: Key-bound `authorizationStore` admission, per-format encryptor dispatch, and Venice key-rejection contract

- **Open PR dependencies:** Wait for PR [#263](https://github.com/13rac1/teep/pull/263) (+ [#228](https://github.com/13rac1/teep/pull/228)).
- **Commit boundary:** Three isolated commits (each with unit tests and owning doc updates in `docs/transport/README.md`, `docs/transport/retries.md`, `docs/transport/testing.md`, and `docs/providers/venice/venice_support.md`):
  1. **Commit 4a — `AuthorizationScope` capability for `authorizationStore` (`internal/provider/provider.go`, `internal/proxy/authorization.go`, `internal/proxy/authorized_route.go`, `internal/proxy/authorized_inference.go`, `internal/proxy/proxy.go`, `internal/proxy/explore.go`, `internal/verify/factory.go`, `internal/verify/verify.go`):**
     - Introduce an explicit `AuthorizationScope` capability (`TLSBound` vs. `KeyBound`) rather than overloading `UsesTLSBinding`.
     - Admit a `KeyBound` entry into `authorizationStore` **only** when `requireE2EE == true` (with an attested E2EE key kind and bounded lifetime: keyset `not_after` for ACI/1, or `AttestationCacheTTL` (1 hour) for `dstack` models that carry no keyset `not_after`). A TOML `venice` config with `e2ee = false` stays off `authorizationStore` on the bounded report cache.
     - Base HTTP client selection (`s.pinnedClientForIdentity` vs. `s.upstreamClient`) strictly on `AuthorizationScope` (`TLSBound` vs. `KeyBound`), **never** on whether `value.identity` is zero-valued. A `TLSBound` provider with a missing `value.identity` must fail closed (add a regression test with a `TLSBound` provider lacking `value.identity`).
     - Update all affected callers:
       - `internal/proxy/authorized_inference.go` (`authorizedAttempt`, `authorizationIdentityDiagnostics` fallback to `value.key.Authority()` for `KeyBound` entries).
       - `internal/proxy/proxy.go`: keep `ProviderUsesTLSBinding` (line 1175), `notCoveredMessage` (line 1694 — whether disabling E2EE falls back to an attested TLS connection), and `?authority=` validation in `handleReport` (line 3437) strictly `TLSBound`-only; switch `endpointHandler` cache/store selection (lines 1988, 2018) and `handleReport` store lookup (line 3445) to the `authorizationStore` admission predicate (`TLSBound`, or `KeyBound` when `E2EE == true`).
       - `internal/proxy/explore.go`: keep `Pinned` (line 55) strictly `TLSBound`-only; switch `handleExploreAttest` (line 106) and `loopbackInfer` (lines 205, 260) to the `authorizationStore` admission predicate so `teep explore` reads Venice reports from `s.authorizations` instead of an empty `s.cache`.
       - `internal/verify/verify.go` (`Run`, `runEvidence`, `report` with `E2EEConfigured` and `ProviderUsesTLSBinding`, and `evidenceE2EEOutcome`) and `internal/verify/tls_inference.go` (`testStandaloneInference`) — keeping `ProviderUsesTLSBinding` strictly for TLS-binding providers while setting `E2EEConfigured` for any provider with E2EE enabled).
  2. **Commit 4b — Per-format encryptor dispatch (`internal/provider/`, `internal/proxy/`, `internal/verify/`):**
     - Reuse the existing per-format dispatch pattern (`AuthorizationKeyACIv2` in `internal/provider/provider.go:130-131` and `ReportDataVerifier` / `GatewayReportDataVerifier` in `internal/proxy/proxy.go:769-772`) to select the encryptor per attestation format (`dstack` vs. `aci/1`) without introducing a new dispatcher type, reconciling with [docs/plans/phalacloud-tinfoil-support.md](phalacloud-tinfoil-support.md).
  3. **Commit 4c — Explicit Venice key-rejection & invalidation contract (`internal/provider/venice/`, `internal/proxy/`):**
     - Define Venice's key-rejection and decryption-failure invalidation rules in provider capability data (following #263's registry): any E2EE decryption failure, unchecked 2xx status (`!= 200`), or upstream key/session rejection invalidates only the used `authorizationGeneration` and requires fresh re-attestation on the next request.
- **Acceptance checks:** `make check`; concurrent multi-model (`dstack` + `aci/1` simultaneously) `-race` tests covering cache miss coalescing, `not_after` and 1-hour `dstack` expiry, `e2ee = false` non-admission into `authorizationStore`, `TLSBound`-without-identity fail-closed test, `/v1/tee/report` and `teep explore` lookups, and generation-safe invalidation.

### Phase 5: Canonical ACI/1 Venice support and final owning documentation pass

- **Open PR dependencies:** Venice meeting confirmation and Venice-side rollout of canonical `/v1/aci/attestation`, E2EE v2.1 forwarding, `attested_sessions`, and end-user receipts.
- **Commit boundary:** One commit for canonical ACI/1 Venice support + owning documentation updates (`docs/providers/venice/venice_support.md`, `docs/attestation_gaps/aci_gateway.md`, `docs/api_support.md`, `README.md`, `README_ADVANCED.md`):
  - Switch Venice ACI/1 models from the compatibility route + custom `X-Venice-TEE-*` E2EE to canonical `/v1/aci/attestation` + E2EE v2.1 + `attested_sessions` / `provider.aci_session_ids` + receipt verification as a **fixed provider configuration/release change** (never a runtime probe that a relay could downgrade back to the compatibility route or v2).
  - Update `internal/proxy/receipt.go` to select `s.upstreamClient` vs. `s.pinnedClientForIdentity` based on `AuthorizationScope` (`KeyBound` vs. `TLSBound`), failing closed if a `TLSBound` provider lacks `value.identity`.
  - Share gateway-scoped authorization across Venice `-p` models when canonical gateway attestation is served, while retaining Venice `dstack` E2EE for `near-ai` models.
- **Acceptance checks:** `make check`; replay integration tests for canonical ACI/1 Venice captures, response-key substitution negative tests, and technical/adversarial documentation review against source files and captures.

### Final Integration Boundary and Completed-Plan Cleanup

- **Final Integration Boundary:** Run `make check`, `make integration`, and `make reports` (with `VENICE_API_KEY` and `TEEP_LIVE_TESTS=1`), then run a fresh independent review over the full combined diff `git diff <base>..HEAD` and all prior findings per [docs/workflows/review.md](../workflows/review.md). Squash any `--fixup` commits, verify empty `git diff <pre-squash-HEAD> HEAD`, rerun invalidated checks, and run the post-squash review.
- **Completed-plan cleanup:** Verify every enduring rule, trust boundary, and limitation lives in its owning maintained documentation, delete `docs/plans/venice_upgrade.md` from the working tree (preserving any unimplemented Venice-blocked portion of Phase 5 in a focused follow-up plan if Venice has not shipped its relay changes yet), check inbound links and `git diff --check`, commit the cleanup, and run a fresh independent review of the final plan-free diff `git diff <base>..HEAD`.

---

## Separate Follow-Up Enforcement PRs (Outside This Plan's Implementation PR)

Per [AGENTS.md](../../AGENTS.md#enforcement-and-allow_fail), changing a factor from allowed to enforced requires its own dedicated pull request citing live fleet data showing every instance passes:

1. **Enforce `nvidia_signature` and `nvidia_nonce_client_bound` on `VeniceACIDefaultAllowFail`:** Remove both waivers from `VeniceACIDefaultAllowFail` in `internal/attestation/report.go` once live captures across all 5 Venice `-p` models confirm `nvidia_payload` is consistently present.
2. **Enforce `e2ee_usable` on Venice:** Remove `FactorE2EEUsable` from Venice's default `allow_fail` lists after Phase 2 (#278) lands and live fleet data confirms every Venice TEE/E2EE model passes.
