# Plan: Venice Provider Upgrade, ACI/1 Hardening, and Authorization Store Migration

- **Status:** Design review complete (ready to start Phase 1)
- **Plan path:** `docs/plans/venice_upgrade.md`
- **Working branch:** `venice_upgrade_plan`
- **Starting baseline SHA:** `4569f3ebc091e9f62ea12622c9883a17d71bed7e` (branched from `subagent-workflows` / PR #288 on top of `main` `daac6ae1dcb2008a8d9bf0451602ae02c6c8e4a0`)
- **Workflow references:** [AGENTS.md](../../AGENTS.md), [docs/workflows/planning.md](../workflows/planning.md), [docs/workflows/review.md](../workflows/review.md)
- **User intent and scope:** Upgrade `teep`'s Venice (`venice`) provider support to match Venice's live `dstack` and `aci/1` deployments, close open Venice- and ACI/1-related bugs in isolated commits or self-contained phases, migrate Venice onto `teep`'s `authorizationStore` for long-lived authorization reuse and cleaner `429` handling, prepare E2EE v2.1 and canonical ACI/1 support for Venice's upcoming rollout, and publish a complete Venice provider reference document.
- **Preserved security invariants:** Fail closed on every enforced validation failure; never downgrade E2EE to plaintext or accept unauthenticated encryption keys; never accept an unverified gateway image, mismatched KMS root/app-ID pair, or unverified Rekor entry; never admit an unbound plaintext route (`e2ee = false` without TLS-SPKI binding) into `authorizationStore`; preserve TLS 1.3, system WebPKI, and Certificate Transparency validation on every outbound request; never bypass `allow_fail` rules (moving any factor from allowed to enforced remains a separate PR with live fleet evidence per [AGENTS.md](../../AGENTS.md#enforcement-and-allow_fail)).
- **Owning documentation:** `docs/providers/venice/venice_support.md` (new), [docs/attestation_gaps/aci_gateway.md](../attestation_gaps/aci_gateway.md), [docs/api_support.md](../api_support.md), [docs/transport/README.md](../transport/README.md), [docs/transport/retries.md](../transport/retries.md), [docs/transport/testing.md](../transport/testing.md), [docs/measurement_allowlists.md](../measurement_allowlists.md), [README.md](../../README.md), and [README_ADVANCED.md](../../README_ADVANCED.md).
- **Cross-plan conflict check:**
  - [docs/plans/phalacloud-tinfoil-support.md](phalacloud-tinfoil-support.md) touches dynamic per-request encryptor selection in `internal/proxy/` and `internal/verify/`. Reconcile Phase 4's per-format encryptor/key dispatch with that plan before editing shared provider interfaces.
  - [docs/plans/supply_chain_caching.md](supply_chain_caching.md) touches `internal/attestation/` (`rekor.go`, `report.go`, `compose_manager.go`, `gateway_template.go`). Reconcile Phases 2–3 against any landed supply-chain caching changes before starting.
  - [docs/plans/tinfoil_endpoints.md](tinfoil_endpoints.md) and [docs/plans/mapleai_support.md](mapleai_support.md) touch `internal/proxy/` and provider registration; no direct conflict with Venice-specific files, but rebase on `main` after PR #263 merges.

## Agent handoff protocol

An incoming agent must be able to resume this plan from Git and this file alone:

1. **Reconcile checkout with this plan (read-only first):**
   ```sh
   git status
   git branch --show-current
   git log --oneline 4569f3ebc091e9f62ea12622c9883a17d71bed7e..HEAD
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
| Pre-implementation design review | Plan accuracy, scope, PR dependencies, and phase boundaries | `07deb052` | `git diff --check` | Round 1 resolved; Round 2 clean (0 material findings) | Done |
| Phase 1 | Venice live schema parity, `compose_manager_*` on Venice `near-ai` dstack, and measurement/fixture refresh | — | `make check`, Venice replay tests | Pending | Pending |
| Phase 2 | ACI/1 gateway hardening and shared fixes (#275, #276, #277, #155 — isolated commits) | — | `make check` | Pending | Pending |
| Phase 3 | ACI gateway compose rule fixes and `GatewaySources` integration tests (#281, #282, #284, #285, #286, #287) | — | `make check` | Pending | Pending |
| Intermediate Integration Boundary 1 | Phases 1–3 (`git diff <base>..HEAD`) + full fixup set | — | `make check`, `make integration` | Pending | Pending |
| Planned pause: PR #263 / #271 rebase | Rebase on `main` after #263 (and #271 if ready) merges; confirm Venice meeting outcomes | — | `make check` | N/A | Pending |
| Phase 4 | Decouple `authorizationStore` from `UsesTLSBinding`, per-format key/E2EE dispatch, `429`/`Retry-After` handling, and #278 | — | `make check` | Pending | Pending |
| Phase 5 | ACI E2EE v2.1 client support and canonical ACI/1 Venice support (sessions, `aci_session_ids`, receipts) | — | `make check`, `make integration` | Pending | Pending |
| Phase 6 | Owning documentation (`docs/providers/venice/venice_support.md`, `aci_gateway.md`, `api_support.md`, `docs/transport/`, `README*`) | — | `make check`, `git diff --check` | Pending | Pending |
| Final Integration Boundary | Phases 4–6 and net combined diff (`git diff <base>..HEAD`) + full fixup set | — | `make check`, `make integration`, `make reports` | Pending | Pending |
| Completed-plan cleanup & final plan-free review | Verify owning docs, delete `docs/plans/venice_upgrade.md`, review `git diff <base>..HEAD` | — | `git diff --check` | Pending | Pending |

#### Open findings and next action

- Next action: Begin Phase 1 (Venice live schema parity, `compose_manager_*` on quote-bound `compose-manager-launcher` composes, and measurement/fixture refresh).
- External dependency (Phase 5): Venice meeting postponed to next week; confirm Venice's timeline for forwarding E2EE v2.1 headers, canonical `/v1/aci/attestation`, `attested_sessions`, and end-user receipts before implementing the Venice-specific relay path in Phase 5 (the generic `internal/e2ee/` v2.1 implementation can proceed independently).
- Open PR dependencies: Wait for PR #263 before Phase 4 and PR #271 before Phase 5; coordinate with PR #261 in Phase 2.

---

## Issues Closed and Open PR Dependencies

### Open issues closed by this plan (isolated commit or self-contained phase each)

| Issue | Title | Phase |
| --- | --- | --- |
| [#275](https://github.com/13rac1/teep/issues/275) | ACI/1: teep does not check which images the gateway runs | Phase 2 |
| [#276](https://github.com/13rac1/teep/issues/276) | ACI/1: key custody accepts any listed KMS root with any listed gateway app id | Phase 2 |
| [#277](https://github.com/13rac1/teep/issues/277) | `build_transparency_log` depends on the order of the Rekor answer and accepts any GitHub signer for an unlisted image | Phase 2 |
| [#155](https://github.com/13rac1/teep/issues/155) | A single unreachable Proof of Cloud signer fails the whole check, and the report names only that peer | Phase 2 |
| [#281](https://github.com/13rac1/teep/issues/281) | ACI gateway compose rule: an unlisted MRSEAM passes `gateway_compose_binding` | Phase 3 |
| [#282](https://github.com/13rac1/teep/issues/282) | ACI gateway compose rule: concurrent first checks of one commit each send both GitHub requests | Phase 3 |
| [#284](https://github.com/13rac1/teep/issues/284) | ACI gateway compose rule: the default branch check asks GitHub for `HEAD` | Phase 3 |
| [#285](https://github.com/13rac1/teep/issues/285) | ACI gateway compose rule: the compare answer from an old minimum commit is over 1 MiB | Phase 3 |
| [#286](https://github.com/13rac1/teep/issues/286) | ACI gateway compose rule: a 403 that is not a rate limit blocks every commit for one minute | Phase 3 |
| [#287](https://github.com/13rac1/teep/issues/287) | ACI gateway compose rule: no integration test covers the `GatewaySources` caches | Phase 3 |
| [#278](https://github.com/13rac1/teep/issues/278) | `serve` sends the first request before `e2ee_usable` and `aci_receipt_verified` are decided | Phase 4 |

### Partially addressed or excluded issues

- **[#131](https://github.com/13rac1/teep/issues/131) (*Proper TLS connection reuse for all providers that support it*):** Partially addressed for Venice in Phase 4 (migrating Venice to `authorizationStore` while keeping `HTTP/2.0` pooled transport). Full closure depends on Chutes and NanoGPT.
- **[#162](https://github.com/13rac1/teep/issues/162) (*`attestAndCache` does not coalesce concurrent attestation fetches*):** Already resolved on `main` by `loadReport` / `awaitSharedReport` in `internal/proxy/report_verification.go` (`s.reportFlight.DoChan`). Close #162 directly on GitHub after verifying existing concurrency tests; do not re-implement it here.
- **[#151](https://github.com/13rac1/teep/issues/151) (*Move the key-rejection contract into provider data and remove the per-provider name switches*):** Covered by open PR [#263](https://github.com/13rac1/teep/pull/263); do not duplicate.
- **[#160](https://github.com/13rac1/teep/issues/160) (*Venice ecosystem: let's talk*):** External coordination thread with Venice; stays open until Venice confirms roadmap items (expected-format pins, E2EE v2.1 relay, canonical ACI/1, standing CI key).
- **[#283](https://github.com/13rac1/teep/issues/283) (*Factor proposal: fail when an attested dstack compose installs root SSH keys from the host*):** Out of scope for this plan (a new cross-provider factor proposal). Note: live capture of `e2ee-qwen-2-5-7b-p` on 2026-12-11 (`dstack-0.5.15`) shows `app_compose.pre_launch_script` is now empty, though earlier fixtures and Phala model CVMs still motivate #283.

### Open PRs to wait for or coordinate with

| Open PR | Author | Overlap | Action |
| --- | --- | --- | --- |
| [#263](https://github.com/13rac1/teep/pull/263) + [#228](https://github.com/13rac1/teep/pull/228) | `ai-13rac1` | Single provider registry and capability-based dispatch across `internal/proxy/`, `internal/verify/`, and `internal/provider/` | **Wait before Phase 4** (rebase `venice_upgrade_plan` on `main` after #263 merges) |
| [#261](https://github.com/13rac1/teep/pull/261) | `amiller` | Resolves `nearaidev/compose-manager-launcher` platform manifest pin to its signed OCI index for NEAR and Venice `dstack` | **Coordinate in Phase 2** (`internal/attestation/rekor.go` and `report.go`); do not duplicate manifest-to-index resolution |
| [#271](https://github.com/13rac1/teep/pull/271) | `h4x3rotab` | Renames ACI session claim `gpu_attested` to `no_unattested_accelerators` in `internal/provider/aci/` | **Wait before Phase 5** (ACI session handling for Venice) |
| [#190](https://github.com/13rac1/teep/pull/190) | `ai-13rac1` | Plan for signed allowlist updates through Sigstore | **Design reference only**; do not invent a competing allowlist update mechanism |

---

## Current Behavior vs. Proposed Behavior

### What `teep` does today (verified at `4569f3eb` and live against `api.venice.ai` on 2026-12-11)

1. **Endpoints and E2EE:**
   - Venice supports only `/v1/chat/completions` → `/api/v1/chat/completions` and `/api/v1/models` ([internal/proxy/proxy.go](../../internal/proxy/proxy.go), [internal/provider/venice/models.go](../../internal/provider/venice/models.go)).
   - Venice uses custom field-level E2EE (`secp256k1` ECDH + AES-256-GCM with `X-Venice-TEE-*` headers) in [internal/provider/venice/e2ee.go](../../internal/provider/venice/e2ee.go), encrypting only `messages[].content` and `choices[].delta.content`. `VENICE_API_KEY` defaults `E2EE` to `true` (`applyAPIKeyEnv` in [internal/config/config.go](../../internal/config/config.go)); TOML `[providers.venice]` leaves `E2EE` `false` unless `e2ee = true` is set.
   - `api.venice.ai` already negotiates `HTTP/2.0` (via Cloudflare) on both attestation and chat completions through `tlsct.NewPooledTransport()`.
2. **Live Venice catalog and attestation schema drift (observed 2026-12-11):**
   - Venice lists 10 TEE/E2EE models (`supportsTeeAttestation: true`, `supportsE2EE: true`, `privacy: "private"`): 5 `-p` models backed by `phala` (`api_version: "aci/1"`) and 5 non-`-p` `e2ee-*` models backed by `near-ai` (`dstack`).
   - All 5 `phala` ACI/1 models now include `nvidia_payload` (`gpu_evidence_omitted: false`) and pass `nvidia_signature`, `nvidia_claims`, `nvidia_nonce_client_bound`, and `nvidia_nras_verified` live. The gateway (`Dstack-TEE/private-ai-gateway@be2eb416`, `dstack-0.5.15`) advertises `service_capabilities.supported_e2ee_versions: ["2", "2.1"]` and `tee_only: true`, adds `attestation.source_provenance.build_output_sha256`, and has an empty `app_compose.pre_launch_script` (no host SSH key injection).
   - All 5 `near-ai` `dstack` models now return `compose_manager_attestation`, `gpu_evidence_omitted`, `ohttp_attestation`, and `ohttp_key_config`, and omit legacy duplicate `quote` and `vm_config` fields. Because [internal/provider/venice/venice.go](../../internal/provider/venice/venice.go) does not declare the new fields and marks `quote`/`vm_config` without `,omitempty`, `response_schema` fails.
   - `VerifyComposeManager` ([internal/attestation/compose_manager.go](../../internal/attestation/compose_manager.go)) and `composeManagerPending` ([internal/attestation/report.go](../../internal/attestation/report.go)) check `raw.BackendFormat != FormatNear`, so `compose_manager_quote`, `compose_manager_tcb`, and `compose_manager_actions` report `NotApplicable` on Venice even though Venice's `near-ai` models now send `compose_manager_attestation`.
3. **Transport, caching, and rate limiting:**
   - `attestAndCache` calls `loadReport` ([internal/proxy/report_verification.go](../../internal/proxy/report_verification.go)), which already coalesces concurrent cache misses via `s.reportFlight.DoChan` (closing the gap described in #162).
   - However, Venice still uses the legacy 1-hour `AttestationCacheTTL` report cache instead of `authorizationStore`, because `endpointHandler` / `handleReport` ([internal/proxy/proxy.go](../../internal/proxy/proxy.go)), `handleAuthorizedEndpoint` / `authorizedAttempt` ([internal/proxy/authorized_inference.go](../../internal/proxy/authorized_inference.go)), `handleExploreAttest` / `loopbackInfer` ([internal/proxy/explore.go](../../internal/proxy/explore.go)), and `newAuthorization` ([internal/proxy/authorization.go](../../internal/proxy/authorization.go)) require `prov.UsesTLSBinding` and a hardware-bound `TransportIdentity` matching `api.venice.ai`.
   - `s.negCache` records HTTP `429` attestation failures (observed live after 10 calls in ~35 s) without honoring `Retry-After`.
4. **Shared ACI/1 and supply-chain gaps:**
   - Gateway image repos in `aci.GatewayImages()` are not enforced in `checkComponentRepoPolicy` when `in.ImageRepos` is empty on ACI/1 (`#275`).
   - `gatewayKMSRootAllow` and `gatewayAppIDAllow` in [internal/provider/aci/keyset.go](../../internal/provider/aci/keyset.go) are two independent slices rather than paired `(KMSRoot, AppID)` records (`#276`).
   - `build_transparency_log` takes the first Rekor entry with a Fulcio certificate and accepts any GitHub Actions signer for unlisted images (`#277`).
   - Proof of Cloud (`PoCClient.CheckQuote`) fails the entire check when one trust-server peer has an expired cert (observed live with `trust-server.scrtlabs.com` on 2026-12-11) and reports only that peer (`#155`).
   - `GatewaySources` and `gateway_compose_template_allow` in [internal/attestation/gateway_template.go](../../internal/attestation/gateway_template.go) have six tracked edge cases and missing integration tests (`#281`, `#282`, `#284`, `#285`, `#286`, `#287`).
   - `teep serve` sends the first request before deferred `e2ee_usable` and `aci_receipt_verified` are decided (`#278`).

### Proposed behavior

- **Schema and verification parity:** Parse all live Venice `dstack` and `aci/1` fields cleanly (reusing `nearparse` types and `,omitempty` optionality), require `compose_manager_*` verification whenever the quote-bound `app_compose` runs `nearaidev/compose-manager-launcher` or `compose_manager_attestation` is present, and refresh measurement allowlists (from reproduced non-dev `meta-dstack` builds) and replay fixtures.
- **ACI/1 and shared verifier hardening:** Fix `#275`, `#276`, `#277`, `#155`, `#281`, `#282`, `#284`, `#285`, `#286`, `#287`, and `#278` with regression tests in isolated commits.
- **Relayed `authorizationStore` and E2EE v2.1:** Allow non-TLS-binding E2EE providers (only when `E2EE` is enabled and attested) to use `authorizationStore` with per-format key validation and `Retry-After`-aware `429` handling; add E2EE v2.1 client support in `internal/e2ee/` and canonical ACI/1 support for Venice once Venice relays it.
- **Documentation:** Publish `docs/providers/venice/venice_support.md` modeled on [tinfoil_support.md](../providers/tinfoil/tinfoil_support.md) and update all shared owning docs.

---

## Ordered Phases and Commit Boundaries

### Phase 1: Venice live schema parity, compose-manager verification, and fixture refresh

- **Open PR dependencies:** None.
- **Commit boundary:** One commit for Venice `dstack` + `aci/1` schema parsing, `compose_manager_*` support on Venice `near-ai` models, and updated measurement allowlists/fixtures.
- **Changes:**
  1. In `internal/provider/venice/venice.go`:
     - Reuse `nearparse.ComposeManagerAttestation` and `nearparse.OHTTP` from `internal/provider/nearparse/auxiliary.go` (compliant with `teeplint`'s ban on `json.RawMessage`, preserving action-count bounds and `.UnknownFields("venice")` propagation), and add `OHTTPKeyConfig *string` (`json:"ohttp_key_config,omitempty"`, matching `internal/provider/nearparse/model.go`) and `GPUEvidenceOmitted *bool` (`json:"gpu_evidence_omitted,omitempty"`).
     - Add `,omitempty` to legacy duplicate optional fields (`Quote`, `VMConfig`, `DupSigningKey`, `RequestNonce`) so `jsonstrict` does not report them as missing when absent.
     - Propagate `ComposeManagerAttestation` into `attestation.RawAttestation`.
  2. In `internal/provider/aci/aci.go`:
     - Add `,omitempty` optional fields `GPUEvidenceOmitted *bool` on the compatibility response, `TeeOnly *bool` on `aciServiceCaps`, and `BuildOutputSHA256 *string` on `aciSourceProvenance`. The `,omitempty` tag is required because `aciServiceCaps` and `aciSourceProvenance` are shared with `aciCanonicalReport`, where `ParseCanonical` (`internal/provider/aci/canonical.go`) fails closed on any missing field.
     - Update `internal/provider/aci/image_provenance_test.go`, which currently asserts `build_output_sha256` is reported as unknown.
  3. In `internal/attestation/compose_manager.go` and `internal/attestation/report.go`:
     - Require `VerifyComposeManager` and `composeManagerPending` whenever `raw.BackendFormat == FormatNear`, OR whenever the **quote-bound `app_compose`** (authenticated by enforced `compose_binding`) runs `nearaidev/compose-manager-launcher`, OR whenever `len(raw.ComposeManagerAttestation) > 0`. This prevents a relay from silently dropping `compose_manager_attestation` (or falsifying unauthenticated `tee_provider`) to turn `compose_manager_*` into `NotApplicable`, while ensuring an unexpected or malformed block is never ignored.
     - Add `FactorCMActions` to `VeniceDefaultAllowFail` if `compose_manager_actions` fails on live Venice NEAR instances (matching `NearcloudDefaultAllowFail` / `NeardirectDefaultAllowFail`), keeping `FactorCMQuote` and `FactorCMTCB` enforced. Update `internal/attestation/report_test.go` (which currently asserts `VeniceDefaultAllowFail` equals `DefaultAllowFail` + `FactorSigstoreVerify`) and document the exception in `docs/attestation_gaps/`.
  4. In `internal/provider/venice/policy.go` and `internal/attestation/dstack_defaults.go`:
     - Refresh observed RTMR0/RTMR1/RTMR2 values for Venice `dstack` in `internal/provider/venice/policy.go`.
     - For the live `dstack-0.5.15` gateway MRTD (`20038376b1450555...`) in `attestation.DstackGatewayMeasurementPolicy()` (`internal/attestation/dstack_defaults.go`, shared by NearCloud, Phala Cloud, NanoGPT, and Venice), independently reproduce the measurement from the official non-dev `Dstack-TEE/meta-dstack` release (`dstack-mr measure`, `is_dev: false`) per [docs/measurement_allowlists.md](../measurement_allowlists.md) before adding it.
  5. Refresh Venice replay fixtures in `internal/integration/` (keeping `venice_aci_2` as a historical `gpu_evidence_omitted: true` fixture alongside refreshed live `dstack` and `aci/1` captures) and update unit tests in `internal/provider/venice/` and `internal/provider/aci/`.
- **Acceptance checks:** `make check`; Venice and ACI replay tests pass; live `teep verify venice` reports zero unknown/missing `response_schema` fields on both `e2ee-glm-5-3-flash` and `e2ee-qwen-2-5-7b-p`.

### Phase 2: ACI/1 gateway hardening and shared verifier fixes (#275, #276, #277, #155)

- **Open PR dependencies:** Coordinate with PR [#261](https://github.com/13rac1/teep/pull/261) on `internal/attestation/rekor.go` and `report.go`.
- **Commit boundary:** Four isolated fix commits (one per issue, each with a regression test that fails without the fix):
  1. **Fix #275 (`internal/attestation/report.go`, `internal/provider/aci/policy.go`):** Ensure `checkComponentRepoPolicy` (and gateway image verification) checks attested gateway compose image repos/digests against `scPolicy.HasGatewayImages()` even when `in.ImageRepos` is empty (ACI/1 has no model-host compose), instead of returning early on `len(in.ImageRepos) == 0`.
  2. **Fix #276 (`internal/provider/aci/keyset.go`):** Replace separate `gatewayKMSRootAllow` and `gatewayAppIDAllow` slices with explicit paired `KMSPin{Root, AppID}` entries checked together in `verifyKeyCustody`, and drop the unverified `2026-08-25` legacy pair if no live deployment uses it.
  3. **Fix #277 (`internal/attestation/rekor.go`, `internal/attestation/report.go`):** Make `build_transparency_log` independent of Rekor entry ordering and refuse arbitrary GitHub Actions signers for unlisted images.
  4. **Fix #155 (`internal/attestation/poc.go`, `internal/attestation/report.go`):** Report per-peer Proof of Cloud outcomes clearly when one signer is unreachable or has an expired certificate, and define quorum/failure reporting so an operator can distinguish a one-peer outage from an unregistered CPU.
- **Acceptance checks:** `make check`; new failing-without-fix unit tests for #275, #276, #277, and #155.

### Phase 3: ACI gateway compose rule fixes and integration tests (#281, #282, #284, #285, #286, #287)

- **Open PR dependencies:** None (reconcile against [docs/plans/supply_chain_caching.md](supply_chain_caching.md) if any commits landed).
- **Commit boundary:** One isolated commit per bug (or grouped commits where two fixes touch the same helper, clearly naming each closed issue in the commit subject) in `internal/attestation/gateway_template.go` and `internal/integration/`:
  1. **Fix #281:** Require `MRSEAM` membership in `checkGatewayOS` / `gateway_compose_binding` when `gateway_compose_template_allow` is configured.
  2. **Fix #282:** Coalesce concurrent first checks of the same `(repo, minimum, commit)` in `GatewaySources.checkPublished` via singleflight so duplicate GitHub compare requests are not sent.
  3. **Fix #284:** Use an explicit branch ref (`refs/heads/<branch>`) rather than `"HEAD"` in `checkPublished`.
  4. **Fix #285:** Avoid the `maxGitHubCompareBytes` (1 MiB) failure when comparing against an old `gateway_min_commit` (e.g., use a bounded metadata/commit-only query or API endpoint that omits full file patches).
  5. **Fix #286:** Distinguish true GitHub rate-limit responses (`429`, or `403` with `x-ratelimit-remaining: 0` or `Retry-After`) from non-rate-limit `403` responses in `rateLimitRetryAt`.
  6. **Fix #287:** Add integration tests configuring `gateway_compose_template_allow` to exercise `GatewaySources` caches (confirmed commits, refusals, rate-limit block, and concurrent callers).
- **Acceptance checks:** `make check`; new `GatewaySources` unit and integration tests pass under `-race`.

### Intermediate Integration Boundary 1 (Phases 1–3)

- **Scope:** Accumulated commits from Phases 1–3 and all unsquashed `--fixup` commits.
- **Required evidence:** `make check`, `make integration`, and a fresh independent boundary review over the full diff and call chains per [docs/workflows/review.md](../workflows/review.md).
- **Exit criteria:** Zero unresolved material findings; `--fixup` commits squashed into their introducing commits with empty `git diff <pre-squash-HEAD> HEAD` tree parity; post-squash review clean (if fixups existed); checkpoint table updated with final SHAs.

### Planned pause: Rebase on PR #263 (and PR #271)

- Wait for PR [#263](https://github.com/13rac1/teep/pull/263) (single provider registry and capability-based dispatch) to merge into `main`, then rebase `venice_upgrade_plan` onto `main` so Phase 4 builds on the new registry rather than duplicating provider-name switches.
- Incorporate answers from the postponed Venice meeting (E2EE v2.1 relay timeline, canonical `/v1/aci/attestation`, `attested_sessions`, end-user receipts, and `near-ai` roadmap) into Phase 5 before starting it.

### Phase 4: Relayed `authorizationStore` support, per-format dispatch, `429` handling, and #278

- **Open PR dependencies:** Wait for PR [#263](https://github.com/13rac1/teep/pull/263) (+ [#228](https://github.com/13rac1/teep/pull/228)).
- **Commit boundary:** Two isolated commits:
  1. **Commit 4a — Fix #278 (`internal/proxy/`):** Decide `e2ee_usable` and `aci_receipt_verified` before sending user inference traffic when those factors are enforced in `teep serve` (or run a bounded, non-user probe on initial authorization acquisition), with regression tests proving user prompts are never sent before enforced deferred factors pass.
  2. **Commit 4b — Relayed `authorizationStore` + per-format dispatch + `429` handling (`internal/proxy/authorization.go`, `internal/proxy/authorized_route.go`, `internal/proxy/authorized_inference.go`, `internal/proxy/proxy.go`, `internal/provider/`):**
     - Decouple `authorizationStore` from `UsesTLSBinding` **only when `requireE2EE == true`** (an attested E2EE key is required for non-TLS-binding admission; if a TOML `venice` config sets `e2ee = false`, it stays on the bounded TTL report cache and is never admitted into `authorizationStore` without an expiration).
     - Update all callers that currently branch on `prov.UsesTLSBinding` or require `value.identity`:
       - `internal/proxy/authorized_inference.go` (`authorizedAttempt` and `authorizationIdentityDiagnostics`): route via `s.upstreamClient` (preserving `HTTP/2.0` pooled transport) when `value.identity` is absent rather than calling `s.pinnedClientForIdentity`, and fall back to `value.key.Authority()` in diagnostics.
       - `internal/proxy/proxy.go` (`handleReport` and `endpointHandler`): query `s.authorizations` for any provider using `authorizationStore` (not only `prov.UsesTLSBinding`).
       - `internal/proxy/explore.go` (`handleExploreAttest` and `loopbackInfer`): use the same `authorizationStore` predicate so `teep explore` reads Venice reports from `s.authorizations` instead of an empty `s.cache`.
     - Support per-format key validation and encryptor dispatch for providers that serve multiple attestation formats (`dstack` + `aci/1` under `venice`), reconciling with [docs/plans/phalacloud-tinfoil-support.md](phalacloud-tinfoil-support.md).
     - Honor `Retry-After` (or short bounded backoff) on HTTP `429` attestation responses instead of blocking `negCache` for the full negative-cache TTL, and define Venice's explicit key-rejection / invalidation triggers in provider capability data.
- **Acceptance checks:** `make check`; concurrent multi-model (`dstack` + `aci/1` simultaneously) `-race` tests covering cache miss coalescing, `not_after` expiry, `e2ee = false` non-admission into `authorizationStore`, `/v1/tee/report` lookup, generation-safe invalidation, `429` handling, and #278.

### Phase 5: ACI E2EE v2.1 client support and canonical ACI/1 Venice support

- **Open PR dependencies:** Wait for PR [#271](https://github.com/13rac1/teep/pull/271) and Venice meeting confirmation for Venice-side relay behavior.
- **Commit boundary:** Two commits:
  1. **Commit 5a — Generic ACI E2EE v2.1 (`internal/e2ee/`, `internal/provider/aci/`):** Implement E2EE v2.1 (`x25519`/`secp256k1` suite binding client reply key and clear fields per `private-ai-gateway` `spec/e2ee-v2.md`) and negotiate v2.1 when advertised in `service_capabilities.supported_e2ee_versions` (benefiting Phala Cloud, NanoGPT, and Venice).
  2. **Commit 5b — Canonical ACI/1 Venice support (`internal/provider/venice/`, `internal/provider/aci/`, `internal/verify/`, `internal/proxy/`):** When Venice relays canonical `/v1/aci/attestation`, `attested_sessions`, `provider.aci_session_ids`, and end-user receipts, switch Venice ACI/1 models from the compatibility route + custom `X-Venice-TEE-*` E2EE to canonical ACI/1 + E2EE v2.1 + receipt verification (updating `internal/proxy/receipt.go` to use `s.upstreamClient` when `value.identity` is absent, while retaining Venice `dstack` E2EE for `near-ai` models). Share gateway-scoped authorization across Venice `-p` models when canonical gateway attestation is served.
- **Acceptance checks:** `make check`; unit and replay integration tests for E2EE v2.1 (including tool calls and reasoning fields, verifying no regression of #240), canonical ACI/1 Venice captures, and response-key substitution negative tests.

### Phase 6: Owning documentation

- **Open PR dependencies:** None (runs after Phases 4–5).
- **Commit boundary:** One documentation commit (following [AGENTS.md](../../AGENTS.md#maintain-documentation) and [docs/writing_style.md](../writing_style.md)):
  - Create `docs/providers/venice/venice_support.md` matching the depth and structure of [docs/providers/tinfoil/tinfoil_support.md](../providers/tinfoil/tinfoil_support.md) (configuration, TOML vs. env `E2EE` defaults, endpoints, `dstack` vs. `aci/1` routing, trust boundaries, attestation evidence, E2EE, supply chain, factor enforcement, limitations, and test coverage).
  - Update [docs/attestation_gaps/aci_gateway.md](../attestation_gaps/aci_gateway.md) to reflect live state (`nvidia_payload` present on Venice `-p`, empty `pre_launch_script`, gateway E2EE v2.1, `tee_only: true`, and fixes from Phases 2–5).
  - Update [docs/api_support.md](../api_support.md), [docs/transport/README.md](../transport/README.md), [docs/transport/retries.md](../transport/retries.md), [docs/transport/testing.md](../transport/testing.md), [docs/measurement_allowlists.md](../measurement_allowlists.md), [README.md](../../README.md), and [README_ADVANCED.md](../../README_ADVANCED.md) so shared contracts live once in their owning documents and `venice_support.md` links to them.
- **Acceptance checks:** `make check`, `git diff --check`, and technical/adversarial documentation review against source files and live captures.

### Final Integration Boundary and Completed-Plan Cleanup

- **Final Integration Boundary:** Run `make check`, `make integration`, and `make reports` (with `VENICE_API_KEY` and `TEEP_LIVE_TESTS=1`), then run a fresh independent review over the full combined diff `git diff <base>..HEAD` and all prior findings per [docs/workflows/review.md](../workflows/review.md). Squash any `--fixup` commits, verify empty `git diff <pre-squash-HEAD> HEAD`, rerun invalidated checks, and run the post-squash review.
- **Completed-plan cleanup:** Verify every enduring rule, trust boundary, and limitation lives in its owning maintained documentation, delete `docs/plans/venice_upgrade.md` from the working tree (preserving any unimplemented Venice-blocked portion of Phase 5 in a focused follow-up plan if Venice has not shipped its relay changes yet), check inbound links and `git diff --check`, commit the cleanup, and run a fresh independent review of the final plan-free diff `git diff <base>..HEAD`.

---

## Separate Follow-Up Enforcement PRs (Outside This Plan's Implementation PR)

Per [AGENTS.md](../../AGENTS.md#enforcement-and-allow_fail), changing a factor from allowed to enforced requires its own dedicated pull request citing live fleet data showing every instance passes:

1. **Enforce `nvidia_signature` and `nvidia_nonce_client_bound` on `VeniceACIDefaultAllowFail`:** Remove both waivers from `VeniceACIDefaultAllowFail` in `internal/attestation/report.go` once live captures across all 5 Venice `-p` models confirm `nvidia_payload` is consistently present.
2. **Enforce `e2ee_usable` on Venice:** Remove `FactorE2EEUsable` from Venice's default `allow_fail` lists after Phase 4 (#278) lands and live fleet data confirms every Venice TEE/E2EE model passes.
