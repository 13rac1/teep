# Venice provider upgrade and ACI/1 verification plan

- **Status** — Phase 0 awaits evidence. Start 1t independently. Complete Phase 0 before 1g. Confirm the source of route policy at 1a before changing dispatch. Phases 1–5 have no implementation commits in this series.
- **Scope** — Verify Venice dstack and ACI/1 evidence, correct shared verification defects, reuse authorizations safely and document the provider. Defer canonical Venice service until the relay supports it.
- **Branch and plan** — `venice_update`, `docs/plans/venice_upgrade.md`. Compare with `303e2d91` (`venice_update_bugfixes_tip`). The original plan (`869c20ec`, [PR 293](https://github.com/13rac1/teep/pull/293)) started at `ab16b235849994c5d8be0db4a012a6c817a70060`. Subsequent merges and rule changes supersede the review at `669746e8`.
- **Invariants** — Resolve one immutable route. Authenticate evidence with a client nonce and bind the encryption key to that evidence. Block enforced failures before sending user data.

  Preserve explicit `allow_fail` findings. Never downgrade format or encryption, trust a provider verdict, or send outside the authorized model, key epoch or transport scope. Use `tlsct` for outbound HTTP, enforce TLS 1.3, WebPKI and CT for inference, and require attested SPKI wherever configured.

  Reject redirects. Publish and invalidate only the matching authorization generation.
- **Ownership** — Create `docs/providers/venice/venice_support.md` under the [provider guide](../providers/README.md). Link to [API support](../api_support.md), [transport](../transport/README.md), [retries](../transport/retries.md), [redirects](../transport/redirects.md), [testing](../transport/testing.md), [measurement policy](../measurement_allowlists.md), the applicable [gap reports](#attestation-gaps-in-each-phase) and [sensitive data](../sensitive_data.md). Keep setup in [README](../../README.md) and architecture in [README_ADVANCED](../../README_ADVANCED.md).
- **Authorization** — Phase 2a.1 includes fresh captures and evidence-backed supply-chain policy updates. Phase 5 uses explicit configuration for validation. This plan grants no permission for live API-key tests, dependency changes, factor promotions, publication or shared history changes.

## Agent handoff protocol

1. Reconcile the checkout before editing.

   ```sh
   git status --short --branch
   git log --oneline 303e2d91..HEAD
   git diff --stat 303e2d91..HEAD
   ```

2. Skip only verified `Done` rows whose commits, checks and reviews still match. Reopen invalidated rows. Update the table in place per [planning](../workflows/planning.md). Follow [AGENTS.md](../../AGENTS.md), [commit rules](../../CONTRIBUTING.md) and [independent review](../workflows/review.md).
3. Give each independent fix its own commit with a regression test that fails before the fix and the owning documentation. Test permitted and refused behavior through production verification.

   Assert no forbidden upstream traffic, publication or eviction. Exercise concurrent callers under `-race`. Run `make check` before each code commit.

   Apply the [gap review](#attestation-gaps-in-each-phase) before marking any implementation step done or pausing it. Check local links and `git diff --check` for documentation. Review every exact commit independently and track fixes with `git commit --fixup=<introducing-SHA>` until the boundary.
4. Run focused tests without live credentials. Confirm each filter ran the intended tests without skips.

   ```sh
   go test -short -race ./internal/config/... ./internal/provider/... ./internal/attestation/... ./internal/e2ee/... ./internal/proxy/... ./internal/verify/...
   go test -count=1 -v -race ./internal/integration/... -run 'Test.*Venice|Test.*ACI|Test.*Gateway|Test.*PhalaCloud'
   ```

5. Use live commands only within explicit authorization. Export only the required credentials in the test environment.

   Use `VENICE_API_KEY` for the Phase 1 commands. At runtime boundaries run `make integration` and at completion `make reports` when authorized and configured for all targeted providers. Set `TEEP_LIVE_TESTS=1` only for authorized live tests.

   Both targets include other providers. `make integration` can load `.env` via `TEEP_TESTS_LOAD_DOTENV=1`. Use an isolated test environment. Require 1v before counting Venice integration or report targets as positive evidence. Record unavailable checks as missing coverage.

### Execution checkpoints

| Phase or item | Target | Commit or ref | Validation | Review | Status |
| --- | --- | --- | --- | --- | --- |
| 0 | Reconcile design and evidence | Base `303e2d91` | Require redacted captures, replays and source checks | Pending evidence review | In progress |
| 1g | Reconcile existing evidence with gap reports | — | Both baseline reports, survey, sources and links | Pending | Pending |
| 1t, 1p, 1s | Transport, probe ordering and compose coverage | — | `make check`, TLS tests, fuzz and replay | Pending | Pending |
| 1a | Review route authority, then implement 1a.1–1a.3 separately | — | Route changes, OHTTP and manager checks | Independent design review before dispatch | Pending |
| 1q, 1b, 1c, 1v, 1d | ACI, measurements, test corrections, fixtures and guide | — | `make check`, replay and live samples | Pending | Pending |
| 2c | Gateway TDX collateral and revocation | — | `make check`, gateway failures | Pending | Pending |
| 2a | Gateway recognition and image policy | — | `make check`, release evidence and replay | Pending | Pending |
| 2l, 2r | Receipt diagnostics and verification | — | `make check`, log and receipt tests | Pending | Pending |
| 2d | Admission before user traffic and probe eligibility | — | `make check`, refusal and concurrency tests | Pending | Pending |
| 2e | ACI v2.1 | — | `make check`, vectors and Phala Cloud exchanges | Pending | Blocked |
| 2b | Checkpoint, signer and entry selection | — | `make check`, authenticated log and artifact evidence | Pending | Blocked |
| 3 | Gateway OS, ancestry and cache tests | — | `make check`, race and integration tests | Pending | Pending |
| Intermediate boundary | Phases 1–3 and all fixes | — | Checks, integration and gap review | Pending | Pending |
| 4 | Authorization reuse, cooldown and invalidation | — | `make check`, concurrent integration tests | Pending | Pending |
| 5 | Canonical Venice sessions and receipts | — | Default refusal and configured replay and live integration | Pending | Blocked |
| Final boundary | Phases 4–5 and all fixes | — | Checks, integration, reports and gap review | Pending | Pending |
| Combined review | Net diff, prior findings and user review | — | Acceptance criteria | Pending | Pending |
| Cleanup | Owning documents, retained evidence, inbound links and plan removal | — | Evidence citations, links and diff | Plan-free review | Pending |

#### Open findings and next action

- Obtain and independently review the Phase 0 evidence before relying on deployment claims. Use authorized collection or retained fixtures. Reconcile the results in 1g. Start 1t independently with controlled transport tests. Confirm the route policy source before dispatch in 1a. Recheck the older `e2ee-qwen3-32b` examples in [CLI help](../../cmd/teep/help.go) and [measurement policy](../measurement_allowlists.md) in 1v.3. Repeat independent design review after substantive decisions or changes.
- Phase 2b requires trusted shard mapping and original envelope bytes. Refuse any required entry without complete evidence.
- Phase 2e requires evidence linking X25519 to verified custody and a positive v2.1 exchange. Both existing Phala Cloud probes used v2.
- Phase 5 requires evidence from Venice for canonical attestation, relay behavior, sessions and receipts. Track coordination in [#160](https://github.com/13rac1/teep/issues/160). A provider model label alone cannot authenticate an expected format.

## Attestation gaps in each phase

Check the affected reports whenever evidence, verification or policy changes. Update each affected claim in the same commit. For a discovery without a code change, commit the supported findings in that phase, even if implementation stops. Record missing evidence and the next check under [open findings](#open-findings-and-next-action). Keep the route blocked when required proof is missing.

| Owning report | When to review | Question to answer |
| --- | --- | --- |
| [ACI gateway](../attestation_gaps/aci_gateway.md) | 1g, 1a, 1q, 1b, 1d, 2–5 | Which deployment, host, key, session and receipt claims can the client verify on each route? |
| [ACI specification](../attestation_gaps/aci_specification.md) | 2r, 2e, 5 | What does the pinned specification require or leave open about custody, forwarding and receipts? |
| [NEAR compose-manager](../attestation_gaps/near_compose_manager.md) | 1s, 1a, 4 | What can the action history establish about local builds, overrides and changes after attestation? |
| [NEAR image provenance](../attestation_gaps/near_image_provenance.md) | 1s, 2b | Which published image, platform and signer can a verifier identify? |
| [Dstack integrity](../attestation_gaps/dstack_integrity.md) | 1c, 3 | Which release measurements can a verifier obtain and reproduce independently? |
| [Dstack KMS custody](../attestation_gaps/dstack_kms_key_custody.md) | 1a, 2e | Which applications can derive keys and what binds each key to verified custody? |
| [CPU and GPU binding](../attestation_gaps/gpu_cpu_binding.md) | 1b, 1d, 5 | Does the evidence associate the GPU with the serving host? |
| [Model weights](../attestation_gaps/model_weights.md) | 1a, 2b, 5 | What does the evidence establish about the weights loaded at runtime? |

Use these owners when the finding applies. Keep deployment observations in deployment reports and protocol limits in the specification audit. Link to shared analysis from the Venice guide. Keep teep implementation limits in the guide or an issue. Link known verifier defects from the relevant report's `Teep Status` and distinguish them from provider limitations.

Record every failed `allow_fail` factor in the applicable report's `Teep Status`. Identify the model, route, date, effective policy, evidence, consequence and remaining control. Separate skips, enforced refusals and untested cases. Distinguish independent verification, gateway assertions and provider claims. Cite the [redacted evidence](#evidence-to-collect-as-implementation-permits) and identify which finding a fix resolves or narrows.

Create `docs/attestation_gaps/venice_integrity.md` only if evidence shows a Venice-specific limit on independent verification that the shared reports cannot adequately cover. Consider alias binding, evidence selection and relay behavior. Follow the [template](../attestation_gaps/TEMPLATE.md), include the verification surface and link the assessment from the [index](../attestation_gaps/README.md) and Venice guide. Apply the same scope test to new findings. Follow the template's resolution and removal procedure when a report ceases to apply.

## Phase 0 — Reconcile dependencies and scope

GitHub status checked on 2026-12-24. Use the checkout to determine implemented behavior.

| Dependency | Disposition |
| --- | --- |
| [PR 263](https://github.com/13rac1/teep/pull/263), [PR 228](https://github.com/13rac1/teep/pull/228) | `591e8dba` includes the registry. PR 228 closed without merging. Remove the rebase pause. [#151](https://github.com/13rac1/teep/issues/151) remains open. Recheck remaining rejection behavior in Phase 4. |
| [PR 261](https://github.com/13rac1/teep/pull/261) | `9c570f04` includes signed OCI index resolution. Preserve it in [#277](https://github.com/13rac1/teep/issues/277). |
| [PR 190](https://github.com/13rac1/teep/pull/190) | Open design reference for signed allowlists. Defer distribution changes. |
| [#155](https://github.com/13rac1/teep/issues/155), [#162](https://github.com/13rac1/teep/issues/162) | `0417704b` reports Proof of Cloud peer shortfalls without changing quorum. `loadReport` already shares concurrent misses. Both issues closed. |
| [#276](https://github.com/13rac1/teep/issues/276) | `14a329ad` checks root and app ID pairs. [PR 314](https://github.com/13rac1/teep/pull/314) includes dstack-0.6.7, MRConfigID v3 and gateway RTMR checks. Keep the unverified August 2026 pair visible in the gap guide. Decide removal separately after checking contract evidence and deployment use. |
| [#282](https://github.com/13rac1/teep/issues/282), [#286](https://github.com/13rac1/teep/issues/286) | `10f9dad9` shares source queries. `8f546444` distinguishes GitHub rate limits from other refusals. Retain regression coverage in [#287](https://github.com/13rac1/teep/issues/287). |
| [#275](https://github.com/13rac1/teep/issues/275), [#278](https://github.com/13rac1/teep/issues/278) | Both reopened. The plan merge changed documentation only. Phase 2 addresses the remaining behavior. |
| [#131](https://github.com/13rac1/teep/issues/131), [#283](https://github.com/13rac1/teep/issues/283) | Limit reuse work to Venice. Defer cross-provider reuse and the proposed host SSH factor to separate work. |

Before shared edits, reconcile [supply-chain caching](supply_chain_caching.md) with Rekor and GitHub lookups, [Phala Cloud Tinfoil](phalacloud-tinfoil-support.md) with encryptor selection, and [Tinfoil endpoints](tinfoil_endpoints.md) and [Maple AI](mapleai_support.md) with registry and endpoint changes. Use current interfaces where the other plans predate the registry.

### Phase 0 decisions

The transport, probe ordering and compose parsing fixes can use controlled tests with the existing formats. They do not need a new route classification policy. Defer that decision to 1a. Complete the admission checks there before counting new live probes as evidence for the upgrade.

Compare both [report targets](../../Makefile) with the catalog and attestation responses. Check for unlisted aliases and unavailable models. Require independent alias policy in 1a and reviewed positive targets in 1v.

- **Compose-manager.** Require this evidence for every supported Venice dstack route. The route requirement prevents removal of the evidence or a waived compose check from disabling verification. Refuse local builds under the service image rule.
- **OHTTP.** Treat OHTTP configuration as auxiliary on the current Venice `v1` chat path. The [chat encryptor](../../internal/provider/venice/e2ee.go) and [probe](../../internal/verify/e2ee.go) identify the inputs to chat encryption. [REPORTDATA](../../internal/provider/venice/reportdata.go) binds the secp256k1 address and client nonce. It establishes no authority for the separate Ed25519 OHTTP signer. Never use the OHTTP configuration for routing, key selection, proof of a factor or inference.
- **Protocol scope.** Limit dstack and ACI compatibility to Venice `v1` chat. Exclude `near-v4` from this upgrade. Never negotiate a different protocol from a response or retry with a weaker one.

## Phase 1 — Verify Venice evidence and refresh fixtures

### Observations at the revision baseline

[Registry construction](../../internal/provider/registry/registry.go) selects the Venice encryptor and compatibility REPORTDATA verifier. [Configuration](../../internal/config/config.go) defaults E2EE to true for both TOML and the environment since [PR 315](https://github.com/13rac1/teep/pull/315). Test explicit `e2ee = false` separately.

Venice serves chat through `/api/v1/chat/completions` and lists models at `/api/v1/models`. The custom `X-Venice-TEE-*` protocol does not protect every request field. Preserve the [endpoint restrictions](../api_support.md).

For Phase 0, record a dated catalog and compare each TEE or E2EE route with its attestation. Check the protocol, model, nonce, quote, GPU fields, keyset and manager actions. Obtain a redacted baseline report for each format under default policy. Replay both, check the referenced compose sources independently and review the results before marking Phase 0 complete.

### 1g — Reconcile the existing gap reports

Use a separate documentation commit for the [baseline observations](#observations-at-the-revision-baseline). Account for all dstack and ACI allowed failures by factor in the applicable reports. Group common causes without losing individual outcomes. Create the Venice guide per the [provider requirements](../providers/README.md#provider-documentation-requirements), link it from the provider index and link each route to the relevant reports. Describe only current behavior.

In the ACI gateway assessment, date the older v2-only and missing GPU observations. Compare them with the new compatibility samples. Separate advertised v2.1 and `tee_only` from verified custody, actual suite use and forwarding. Distinguish GPU payload presence from verified signatures, nonce binding and host association. Distinguish complete reports from attestation-only samples.

### Evidence to collect as implementation permits

Collect live samples only with authorization. Record UTC time, code revision, authority, exact model, effective policy and factor outcomes. Retain the client nonce and signed bytes. Remove credentials, account identifiers, inference exchanges and upstream error prose per [capture rules](../workflows/planning.md#updating-progress-in-place). Check each replay in a clean environment. Keep independent source lookups separate from traffic that teep actually sent.

| When | Required evidence |
| --- | --- |
| After 1t and 1p | Count HTTP transmissions in controlled TLS tests for both existing formats. Require one send for an eligible probe and zero on refusal. A recorded outcome cannot demonstrate ordering. |
| After 1s through 1d | After 1a, and after 1q and 1b for ACI, pair an eligible live probe for each format with controlled refusals. Capture each served route and evidence variant under the reviewed policy. Include complete compose source, registry, index and signer lookups. Obtain GLM Flash or DeepSeek dstack positive evidence and a Qwen local-build refusal if still deployed. Record real null or absent OHTTP evidence if available. Label constructed negative cases separately. |
| Before each dependent step in 2a–2e and again in production verification | Repeat image comparisons on each authorized deployment. Retain exact verified subjects, checkpoints, trust material and unresolved images. Record actual probe count, billing units if available and receipt outcomes per model and generation. Obtain the custody and v2.1 evidence in 2e before relying on a probe. |
| After 3 and 4 | Record actual branch and minimum comparisons, cold and shared request counts, cache reuse, invalidation and renewal across a key change. Retain only nonsecret timing and status metadata for natural throttling and recovery. Do not induce quota exhaustion. |
| After 5a and 5b | Repeat the default and configured tests in Phase 5 with distinct caches. Retain canonical evidence and validated session, suite, receipt and request-hash outcomes for both response modes. Use reproducible local protocol vectors for byte-level checks that would otherwise require retaining inference content. |

Once the applicable Phase 1 checks above are in place, verify two approved candidates with default enforcement in fresh private directories under `CAPTURE_ROOT`.

```sh
go run ./cmd/teep verify venice --model e2ee-glm-5-3-flash --capture "${CAPTURE_ROOT:?}/dstack"
go run ./cmd/teep verify venice --model e2ee-qwen-2-5-7b-p --capture "${CAPTURE_ROOT:?}/aci"
```

The 2026-12-11 observation of HTTP 429 after ten requests in about 35 seconds remains historical and unverified. It sets no rate or timeout. Record the next natural occurrence in 4c.

### Implementation commits

1. **1t — Fix transport replay before counting probes.** The [proxy POST](../../internal/proxy/proxy.go) and [Venice probe](../../internal/verify/e2ee.go) use `bytes.NewReader`, which lets Go set `GetBody`. A single application attempt can still send the body again on HTTP/2.

   Require `GetBody == nil` as in [`PrepareInference`](../../internal/provider/inference.go) and remove the probe's per-request `Connection: close`. Check both request builders and count transmissions with a TLS HTTP/2 server. Exercise a retryable stream refusal after body consumption. Require no second transmission and continued progress of an unrelated stream. Update the [transport contract and tests](../transport/testing.md).

   `doE2EEStreamTest` owns the client from `e2eeTestClient`. Defer `CloseIdleConnections` before sending so it runs after response body cleanup and also on request failure. Verify cleanup on success, error and cancellation with and without the capture wrapper. Leave injected clients and shared proxy pools with their owners per [transport](../transport/README.md).
2. **1p — Fix standalone probe ordering.** [`evidenceVerifier.report`](../../internal/verify/verify.go) calls `e2eeProbe` before gateway source checks, compose-manager verification, ACI key custody and replica verification. [`testE2EEVenice`](../../internal/verify/e2ee.go) can send a billable synthetic request with the supplied key before the report blocks it.

   Finish all existing prerequisite checks first. Repeat these tests with the additional route and evidence checks as they land. Set `E2EEConfigured` from the actual probe configuration independently of TLS binding. Defer only the pending result so enforcing `e2ee_usable` cannot block its own test. Check route identity, key binding, expiry and NRAS admission before the single live probe. Finalize the probe factor and blocking decision before returning the report.

   Test default and enforced `e2ee_usable` policies. Keep a failed or skipped probe visible. Send no live probes offline or during replay, including replay with a test key but no recorded E2EE result. Preserve the standalone Venice E2EE diagnostic when `serve` has opted out of encryption. Test the two modes separately. A diagnostic cannot enable proxy E2EE or authorize a plaintext probe.

   **1p.1 — Fix replay defaults first.** Correct [replay configuration](../../internal/integration/verify_run_test.go) for Venice, including [concurrent formats](../../internal/integration/venice_concurrent_formats_test.go). Load the production default with E2EE on, then test an explicit opt-out separately. Keep replay isolated from live credentials. Assert the effective mode and binding for each route.

   **1p.2 — Order the live probe.** Count chat POSTs with a TLS test server through `verify.Run`. Require one for an eligible live probe and zero for blocked evidence, a failed key binding, invalid custody or expired authorization. Exercise both Venice formats and verify that other providers keep their probe contracts. A replay with `CapturedE2EE` cannot prove ordering.
3. **1s — Fix incomplete compose coverage, [#165](https://github.com/13rac1/teep/issues/165).** Deliver the shared parsing precondition in [supply-chain caching](supply_chain_caching.md) once, before launcher detection and gateway image checks. If it has landed, verify its coverage and reuse it. Update [compose extraction](../../internal/attestation/compose.go), both verification callers, [result collection](../../internal/attestation/instances.go), report evaluators and [NEAR verification](../providers/near/near_attestation.md) together.

   Bind the original bytes. Use a bounded structural parser for supported `services.*.image` entries with the pinned YAML library. Return unknown fields to the caller. Reject malformed or ambiguous input, unsupported resolution and overflow. Never scan raw text after a parse error. Preserve each tier, repository and digest relation even when lookups share bytes.

   Keep tag-only services visible. They cannot satisfy a digest requirement. Verify literal pinned defaults, including `COMPOSE_MANAGER_IMAGE` and `OTELCOL_MANAGEMENT_IMAGE`, without reading the environment or running scripts. Record the runtime override gap and keep separate action-file checks. Compare all required components with their results. A missing lookup cannot disappear from an enforced signer check because `sigstore_verification` is allowed to fail.

   In the compose-manager and image provenance reports, distinguish the services a verifier can enumerate from the images and runtime values it can authenticate. Scope Venice findings to deployments that use the launcher.

   Fuzz the parser. Test duplicate services, comments, variable defaults and overrides, 65 digests, shared digests across repositories and tiers, and a missing final result. Count required and diagnostic requests separately. Replay NEAR and Venice with the required registry and signed index exchanges. Preserve the [historical launcher lookup failure](../../internal/integration/testdata/current/venice_dstack/report.txt) as a refusal case where required signer evidence is absent.
4. **1a — Route classification and Venice dstack evidence.**

   **Point of discussion.** Decide how both `serve` and `verify` establish the expected evidence before selecting a verifier or applying format-specific policy. Reconcile the authority, exact model, aliases, `upstream_model` and supported protocol with the provider contract and redacted samples. Both formats can use `v1`. A protocol name alone cannot distinguish them.

   Compare a reviewed local mapping with an authenticated source for the same requirements. Do not assume a static model list is necessary. Require a trusted expectation independent of the returned attestation, a model suffix or catalog claim. Document how to handle new models and migrations. Refuse ambiguous, unknown and conflicting routes. Test that substituting a valid report of the other format cannot remove a mandatory check.

   Resolve the expected protocol and evidence requirements once for the configured authority and exact model before any verification or cache reuse. Carry that decision unchanged through both callers. Bring any necessary route setup forward from 4b without changing authorization reuse. Check both E2EE and explicit TLS-only operation. On the `v1` E2EE path require the outer `ecdsa` algorithm and the bound secp256k1 key. Verify request selection in the attester, proxy and standalone probe with controlled TLS tests. If the GET query changes, capture new exchanges for exact [replay matching](../../internal/capture/capture.go).

   Reject mixed formats, duplicate markers, null or empty `api_version` and unsupported versions before applying `allow_fail`. A non-null `gateway_attestation` already selects an unsupported [format](../../internal/formatdetect/detect.go) for Venice. Reject `gateway_attestation`, `model_attestations` or `all_attestations` by presence on either Venice `v1` variant, including null, empty and partial batches. Test a batch with an otherwise valid top-level quote and key. Preserve the matching ACI quote echo in 1q. Require zero authorization publication and zero probe or proxy chat sends on rejection.

   **1a.1 — Resolve and check the route.** Freeze the reviewed mapping at startup for the lifetime of the server. Require one expected protocol and format per provider, normalized authority and exact model. Validate aliases and expected upstream IDs before use. Reject conflicting configuration at startup. Treat an unlisted alias as unknown until reviewed, even with a matching echo. Never share authorization on the strength of a common upstream string.

   Check policy before [report cache access](../../internal/proxy/proxy.go), [shared verification](../../internal/proxy/report_verification.go), Explore, standalone verification and the [Phase 4 store](../../internal/provider/route.go). The existing keys omit policy revisions. Keep the authority and mapping fixed across requests. Require a restart with fresh caches for a change. Test a same-model format change with two server instances. Warm the first cache, then repeat with verification still in progress on the first instance. The second must verify independently in both cases. A late result from the first cannot publish or evict on the second. Test alias conflicts and unknown routes with zero sends.

   Reassess the ACI gateway report's format selection risk. Document the source of alias and route authority and what remains outside the quote. Apply the [Venice assessment criteria](#attestation-gaps-in-each-phase) to any remaining provider limitation.

   Use three independently tested commits for 1a. Test the route checks against both shapes in 1a.1. Connect dispatch only when all required verifiers for a route are ready. No intermediate commit may authorize a route with a pending required check.

   **1a.2 — Check auxiliary OHTTP data.** Reject malformed, contradictory and ambiguous evidence. Cover `ohttp_attestation` and nullable `ohttp_key_config`. Check the nested algorithm, encodings, Ed25519 signature over the decoded configuration and agreement of both copies when present. This checks consistency only. Reject a changed signature or conflicting copy even when `response_schema` is allowed to fail.

   In the guide distinguish auxiliary signature consistency from attested key custody. Test missing and null fields separately. Historical Venice responses show [neither field](https://github.com/13rac1/teep/blob/f5e5d67c765253c41031dc8012f903fe89fa9a0b/internal/integration/testdata/venice_e2ee-qwen3-5-122b-a10b_20260405_221756/responses/0001_api.venice.ai_api_v1_tee_attestation.body) and [only a flat field](https://github.com/13rac1/teep/blob/b299afbcdb2e7f4d3a332facdec24d48b5f965fd/internal/integration/testdata/venice_e2ee-qwen3-5-122b-a10b_20260424_015841/responses/0001_api.venice.ai_api_v1_tee_attestation.body). Use retired shapes as negative cases. Label constructed null cases separately. Never expose an OHTTP endpoint or accept an auxiliary key as a chat key. If a route requires OHTTP or its applicability is unclear, refuse that route. Record any missing verifier for a served route in an issue. Require full verification before adding support.

   **1a.3 — Verify the manager evidence when enabling dstack.** Fix [Venice parsing](../../internal/provider/venice/venice.go) and compose-manager verification together so recognized evidence cannot disappear between parsing and verification. Use `jsonstrict.Unmarshal` and [nearparse](../../internal/provider/nearparse/auxiliary.go) types.

   Check `gpu_evidence_omitted` against the supplied GPU evidence. Return unknown paths to the caller, preserve action limits and propagate `ComposeManagerAttestation.Bytes()` into `RawAttestation`. Treat `quote`, `vm_config`, `signing_key` and `request_nonce` as optional duplicates only after checking their wire names and consistency. Require `intel_quote`, nested VM configuration, `signing_public_key` and the client nonce.

   Use one applicability rule in [VerifyComposeManager](../../internal/attestation/compose_manager.go) and [composeManagerPending](../../internal/attestation/report.go). Keep `FormatNear` mandatory. Apply the Venice dstack requirement through trusted route policy from registry construction. Other providers also use `FormatDstack`. Do not branch on provider names or require the launcher on every dstack deployment. Present evidence or an authenticated compose that runs `nearaidev/compose-manager-launcher` also requires verification.

   Test removal of both the manager evidence and the launcher indication with `compose_binding` allowed to fail. The route must still require the manager quote, TCB and actions. Keep the Venice defaults and add no actions waiver.

   Pass the binding result from both `internal/proxy/proxy.go` and `internal/verify/verify.go`. Never use unauthenticated compose to exclude required checks. Test missing evidence, quote and measurement mismatch, nonce and action binding, unavailable sources and valid deployments.

   Compare with [NEAR compose-manager](../attestation_gaps/near_compose_manager.md) and `nearai/compose-manager` revision `c6684d61b1f133ad19c8bfe694a65cdf62ed8f7c`. Document the limits of retained actions and any local builds. Check which shared identity and weight claims apply to these deployments.

   Require zero probe and proxy chat POSTs for missing or invalid required compose-manager evidence. In 1a update direct report construction in [venice_test.go](../../internal/integration/venice_test.go) and concurrent replay. Capture all required compose source exchanges for a positive replay under normal policy. Test missing source replies as a refusal. The old dstack fixture lacks these exchanges. Do not borrow the NEAR actions waiver.
5. **1q — Fix contradictory ACI quotes.** [`aciToRaw`](../../internal/provider/aci/aci.go) warns and continues when the top-level `intel_quote` differs from `attestation.evidence.quote`. Reject conflicting echoes before verification even when `response_schema` is allowed to fail. Test matching echoes, conflicting echoes and the canonical report without a top-level echo.
6. **1b — ACI compatibility schema.** Update [ACI parsing](../../internal/provider/aci/aci.go) and `image_provenance_test.go`. Recognize optional `gpu_evidence_omitted`, `service_capabilities.tee_only` and `attestation.source_provenance.build_output_sha256`.

   Preserve canonical required fields, reject invalid types and conflicting GPU evidence, and test both formats. Never accept a build claim as proof of provenance. Update the ACI gateway assessment for the quote and schema checks in 1q and 1b. Record what the GPU fields establish and check the scope of the hardware binding report.
7. **1c — Measurements.** Identify the deployed GPU image and reproduce RTMR1 and RTMR2 from official non-development assets per [measurement policy](../measurement_allowlists.md). Use the release-specific tool, such as `mk-image-mr` for dstack-nvidia-0.5.12 or `dstack-mr measure` for 0.5.15. Record the release, tool revision, asset digest and deployment parameters. Keep gateway images separate.

   Update `venice.DefaultMeasurementPolicy` only for reproduced values. Test a mismatch. Leave hardware-specific RTMR0 policy unchanged. Reconcile the dstack integrity report with the independent release checks and any remaining reliance on provider discovery.
8. **1v — Fix live validation.** Complete these three commits before running the live suite. Update [testing instructions](../transport/testing.md) with each change.

   **1v.1 — Remove inference content from test output.** The [shared helpers](../../internal/proxy/integration_common_helpers_test.go) and [Venice tests](../../internal/proxy/integration_venice_test.go) print response text, snippets, tool values and error bodies. Apply the [metadata allowlist](../sensitive_data.md#allowed-protocol-metadata) to logs, assertion failures and skip messages. With synthetic replies, assert that verbose output contains none of the supplied content or credentials on success, refusal and malformed responses.

   **1v.2 — Preserve live failures.** Replace the retry loop in `E2EEPlaintextToolCalls` with one attempt. Fail on transport, HTTP, body read and decoding errors. Check the chat status and completion before accepting the report in `AttestationReport`. Test these failures with controlled responses and assert no second request. Only a valid completed reply without tool calls can leave tool coverage unavailable. Record that result separately from a pass.

   **1v.3 — Select routes and check their factors.** Update the Venice suite and [report targets](../../Makefile) together. Replace the unapproved Qwen example in [setup](../../README.md), [CLI help](../../cmd/teep/help.go) and [API support](../api_support.md) with a reviewed route. The live helpers set `Offline: true` except where the report subtest overrides it. Use production enforcement for every positive test. Retain explicit TLS-only controls separately.

   Use a reviewed dstack model and a reviewed ACI compatibility model. Use the two Phase 1 command models above as candidates. Confirm their current deployments before each run. Replace the old fixed targets and the default Qwen3.6 success case. Make the model selection explicit in both report targets and the integration suite. After this change, run the following commands in the isolated environment with live authorization.

   ```sh
   VENICE_E2EE_MODEL=e2ee-glm-5-3-flash make integration-venice
   VENICE_E2EE_MODEL=e2ee-qwen-2-5-7b-p make integration-venice
   make report-venice report-venice-aci
   ```

   Check the expected format independently of the returned fields. For dstack require the model quote, model REPORTDATA and manager checks. For ACI require the gateway quote, gateway REPORTDATA and key custody. Assert the visible allowed failures for the absent model quote and binding. Require actual encrypted response confirmation for the E2EE cases in both client modes. Test local builds, unapproved aliases and unavailable models separately with zero chat transmissions. A changed deployment requires review before replacing a test input.
9. **1d — Replay and provider guide.** Include minimal redacted fixtures and owning documentation with each preceding fix. Complete coverage in [integration tests](../../internal/integration/venice_aci_test.go).

   Keep historical `venice_aci_2` as evidence of missing GPU data. Expect a failed payload check and allowed skips for the signature and nonce checks. Test invalid GPU evidence separately. Add fresh GPU-present samples and compare gateway identity only within a common key epoch. Preserve signed bytes while removing secrets, account identifiers and inference content.

   Compare each new factor outcome with 1g. Explain changed results by route and evidence, including any remaining allowed failures. Update the ACI deployment assessment and check whether the hardware binding analysis changes. Check the Venice guide and its [provider index](../providers/README.md) entry against the new fixtures. Record in the checkpoint which shared reports cover Venice and whether the evidence warranted a separate assessment. Revisit that decision when the evidence changes.

**Acceptance.** Run the handoff checks, both live commands when authorized and the replay tests. Require no unknown or missing schema fields for current positive samples. Confirm that required evidence cannot become optional through format selection and that an enforced failure prevents inference.

## Phase 2 — Shared verification and ACI E2EE

Start with 2c because gateway TDX checks do not depend on Rekor or a new suite. Complete the independent receipt and admission work before waiting for external evidence. Steps 2e and 2b have separate prerequisites. Review each independently as its evidence becomes available. Neither blocks the other or the independent Phase 3 work. Both remain required at the intermediate boundary. Split work into separate pull requests when an open design decision would delay unrelated fixes.

Use separate commits for each approved item. Keep the Venice cooldown change with the two cache paths in Phase 4. Update the affected [gap reports](#attestation-gaps-in-each-phase) and owning guide with each change. In the ACI gateway assessment, reconcile gateway collateral in 2c, receipt coverage in 2r and the guarantees before the first user request in 2d.

For 2r and 2e, compare the pinned protocol revision with the revision in the ACI specification audit before changing any protocol claim. Keep the audit's scope explicit.

Reconcile affected factor tables and counts against the code for [#317](https://github.com/13rac1/teep/issues/317) without taking on unrelated documentation.

1. **2c — Gateway TDX, [#310](https://github.com/13rac1/teep/issues/310).** `evalGatewayTCBCurrent` and `evalGatewayTCBNotRevoked` currently return `NotApplicable` for TDX. Evaluate the gateway's own authenticated Intel PCS collateral, TCB status and PCK revocation independently of model results.

   Follow existing TDX policy for status classification and explicit offline skips. Cover current, outdated and revoked states, absent or invalid collateral, upstream errors and SEV-SNP regression cases. Test blocking under enforcement and accurate reporting under explicit allowed policy.

   Defer separate SEV-SNP revocation work ([#297](https://github.com/13rac1/teep/issues/297)).
2. **2a — Gateway images, [#275](https://github.com/13rac1/teep/issues/275).** [checkComponentRepoPolicy](../../internal/attestation/report.go) returns early without model repositories. Verify authenticated gateway compose images independently against [gateway policy](../../internal/provider/aci/policy.go).

   Use the complete service list from 1s. Test missing, unlisted and mixed images with and without model repositories, plus dstack without gateway evidence. Report the gateway result independently even when the model factor fails for absent model evidence. Preserve existing enforcement.

   Replay both Phala Cloud captures cited in 2e against the baseline policy. Each lists seven pinned services. `grafana/alloy` and `ghcr.io/phala-network/cvm-log-collector` are absent from the five [gateway entries](../../internal/provider/aci/policy.go). Require visible findings for both before updating policy.

   Check Venice deployments for the same images. Neither a repository name nor the release of a compose file proves the signer of each image. Keep any findings pending separate review.

   **Point of discussion.** Specify which repository, digest and provenance checks the policy supports. Keep any promotion of an allowed check in a separate PR. Do not move a waived check into an enforced factor to change policy indirectly.

   **2a.1 — Review the gateway policy in a separate commit.** Collect fresh redacted captures for affected deployments with authorization. Use attestation-only requests for image comparisons. In particular, [standalone verification](../../internal/verify/tls_inference.go) with `--capture` can send a Phala Cloud probe before the 2d suite check exists. Do not use that path to collect image evidence. Match the bound compose and digests to independently reviewed release manifests, source revisions and available build or signer evidence. Establish the role and permitted deployments of each image. Check Venice, Phala Cloud and NanoGPT before changing their shared list. Restrict a deployment-specific approval to its verified scope.

   Update `GatewayImages` only for justified entries. In the ACI gateway assessment, distinguish compose binding, repository recognition and signer verification for each affected deployment. Record the limits of `ComposeBindingOnly` and any unconfirmed images. Retain a negative control for an unapproved image and replay before and after the change. Observing an image in a capture does not authorize it. Leave unconfirmed entries unlisted.
3. **2l — Fix receipt diagnostics before extending receipt use.** The [proxy](../../internal/proxy/receipt.go) and [standalone check](../../internal/verify/receipt.go) log receipt IDs. The [fetcher](../../internal/provider/aci/receipt_fetch.go) includes IDs in errors. Keep IDs for protocol lookup and comparison only. Apply the [metadata allowlist](../sensitive_data.md#allowed-protocol-metadata) to explicit fields, wrapped errors, report details and [HTTP diagnostics](../../internal/tlsct/transport.go), including paths and URL errors. Preserve typed failure categories, status, cancellation and generation-specific invalidation.

   Use distinct synthetic IDs in headers and receipts. Assert neither appears in logs or returned diagnostics on success, unknown fields, mismatch, malformed evidence, 404, timeout, cancellation and interrupted streams. Check debug logging and both callers. Update the [transport guide](../transport/README.md).
4. **2r — Fix shared receipt verification before using probes.** The [proxy](../../internal/proxy/receipt.go) and [standalone verifier](../../internal/verify/receipt.go) call `aci.VerifyReceipt`. Apply the forwarding and serving-attempt requirements in 5b here for successful aggregator responses. Test both modes with Phala Cloud evidence and update its guide. Keep the documented v2 request-hash limitation separate. Repeat these checks with v2.1 in 2e and with Venice's model mapping in 5b.
5. **2d — First request, [#278](https://github.com/13rac1/teep/issues/278).** `serve` defers `e2ee_usable` and `aci_receipt_verified`.

   **Point of discussion.** Decide whether the extra billable synthetic request per model and generation is acceptable and which routes can verify it. When a factor is applicable and enforced, require proof before user traffic or refuse the request. A shared probe must use the verified route, key and existing bounded verification context.

   Send no user content. Apply the prerequisite checks from 1p. Recheck validity before publication. A successful probe cannot verify a later response or replace its receipt.

   List the applicable routes and their supported probe endpoints, cost and receipt requirements. Include TLS-only routes with enforced receipts. Count probes separately from user attempts.

   **Access and billing.** Only an inference request that passes local access checks may start a billable probe in `serve`. [Explore attestation](../../internal/proxy/explore.go) can load evidence without the [local inference API key](../../README_ADVANCED.md). Keep metadata requests free of inference. Test zero chat POSTs for `/explore/attest`, `/v1/tee/report` and unauthorized inference. Test authorized `/explore/infer` after a metadata hit and while joining the same verification. Shared evidence alone cannot satisfy a required probe or publish a usable authorization.

   **Suite prerequisite.** In a separate commit before adding probes, check the authenticated canonical keyset in both `serve` and `verify` before any encrypted send. For a canonical route requiring v2.1 under §10.1, refuse encrypted probes and user requests until 2e verifies custody and implements the suite. Test zero inference transmissions with both Phala Cloud fixtures, including the standalone path. Keep their historical v2 outcomes separate from current eligibility. Never substitute v2 or plaintext. Test eligible probes with verified v2-only evidence or another supported route. In 2e repeat 2d with v2.1 before enabling those routes.

   [`EvidenceScope`](../../internal/provider/route.go) omits the model for a shared router. Never put a model's probe success in the [shared router report](../../internal/proxy/authorization.go). On a cache hit and after joining verification, require the applicable proof for this model and generation before dispatch. Share only equivalent probes. Test two models with different outcomes, cancellation, eviction of a model view and replacement during a probe. Preserve router reuse and the model isolation in [transport](../transport/README.md).

   Test probe refusal, cancellation, concurrent first requests, streaming and non-streaming receipt failure and no publication on enforced failure. Document any stream bytes a client can receive before final receipt verification in [transport](../transport/README.md).
6. **2e — ACI v2.1.** Use `Dstack-TEE/private-ai-gateway` revision `2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6`, `spec/e2ee-v2.md` §10 and `spec/e2ee-v2-test-vectors.md`. Update `internal/provider/aci` key selection, `internal/e2ee`, proxy and verify together.

   Require v2.1 when the authenticated canonical keyset lists its X25519 suite, even when a v2 key shares its ID. Reject a missing authenticated key when policy requires v2.1. Ignore unsigned version claims for selection.

   Separate the secp256k1 key used in existing custody checks from the X25519 encryption key. Preserve KMS root and app ID verification. In `src/dstack.rs` the gateway receives a KMS signature over the purpose and a secp256k1 counterpart for the X25519 role.

   Check whether a compatibility keyset repeats the X25519 key bytes in its custody entry. Equality of these fields cannot prove the KMS relationship.

   Establish how verified evidence links that counterpart to the selected X25519 key or refuse the key. The legacy custody chain alone cannot authenticate X25519. Require verified custody evidence and bind the selected suite and key to the same canonical quote and generation in both serve and verify.

   Document the verified chain and any missing link in the KMS custody report. Record advertised, authenticated and exercised suites separately by deployment in the ACI gateway report.

   Both [standard](../../internal/integration/testdata/current/phalacloud_aci/responses/0001_tee.redpill.ai_v1_aci_attestation.body) and [rapid](../../internal/integration/testdata/current/phalacloud_aci_rapid/responses/0001_rapid.inference.phala.com_v1_aci_attestation.body) Phala Cloud keysets already list v2.1. Their recorded probes used v2. Before enabling 2e, obtain verifiable custody evidence and a positive v2.1 exchange. If either is unavailable, keep 2e blocked and resolve its scope before the intermediate boundary. Never select v2 on a keyset that requires v2.1.

   Refuse absent or mismatched custody even with a valid X25519 entry. Bind the reply key and request body as specified, verify the response and clear ephemeral secrets on every exit. Update [API support](../api_support.md) and [Phala Cloud support](../providers/phalacloud/phalacloud_support.md).

   Ship v2.1 with header selection and `ReceiptRequestHash` in [inference preparation](../../internal/provider/inference.go) and receipt verification in the proxy and [standalone probe](../../internal/verify/tls_inference.go). These paths currently depend on `*e2ee.ACIv2Session`. Check the same type assertions in `internal/e2ee/relay.go` and `internal/e2ee/sse.go`. Keep a common session type if it can enforce both suites without ambiguity.

   Carry the authenticated suite and key through authorization, `InferenceInput` and `encryptInference` in the same change. The current path passes only the signing key and backend format to the ACI encryptor. Exercise both suites through canonical Phala Cloud request preparation, using authenticated v2-only evidence for the v2 case. Use real protocol exchanges for the v2.1 checks. Recorded `CapturedE2EE` outcomes cannot establish these results.

   Check every response MAC before releasing that object. Cover invalid SSE lines and changed event order with the pinned vectors and a receipt over the raw stream. Check version-specific headers, session pinning, keyset digest and receipt verification in serve and verify. Preserve the documented Phala Cloud v2 receipt limitations. For v2.1 require a reproducible restored request hash before sending. A generic stream check or a receipt without the request comparison cannot satisfy the v2.1 test.

   Test both suites with request `messages[].reasoning`, `messages[].reasoning_content` and tool-call arguments. Under v2.1 encrypt each defined string at its specified path (§10.5). Fix the existing v2 handling of request reasoning in its own commit before enabling v2.1. Refuse these free-text inputs on v2 before transmission. Assert no clear values on the wire. Cover response refusal text, tool arguments and log probabilities under v2.1. Distinguish [upstream SSE](../../internal/provider/aci/e2ee.go) reassembled for a non-streaming client from an upstream JSON response. Use separate vectors for buffered response verification and claim live buffered support only with an actual buffered exchange.
7. **2b — Rekor verification.** Implement the following fixes as separate commits. Share the results with [supply-chain caching](supply_chain_caching.md) without adding persistent storage. Update [NEAR verification](../providers/near/near_attestation.md), [image provenance gaps](../attestation_gaps/near_image_provenance.md), [model weight claims](../attestation_gaps/model_weights.md), README_ADVANCED and the affected provider guides. Exercise the same checks in serve, verify and replay.

   Collect manager and launcher bundles to test selection among multiple candidates. Require the selected entry to match throughout. Never combine the SET or proof of one entry with the envelope of another.

   For every bundle, compare the payload hash, signature and exact envelope hash with the DSSE record in its own transparency log entry.

   Capture the original envelope bytes from the signing or publication path before any JSON reserialization. Preserve the payload type, signature and certificate with the corresponding entry. Require both recorded hashes to match. Include a test where the payload and signature match but the envelope hash differs.

   In the provenance assessment, distinguish missing capture bytes from evidence the publisher omits. State which signed subject and platform a verifier can establish. Check the separate claim about loaded weights even when image verification succeeds.

   Require trusted metadata for shard ordering. Observed tree sizes alone cannot establish the index relationship.

   **Evidence required before implementation.** Obtain signed checkpoints, trusted log and shard metadata, historical signing keys and Fulcio chains with validity periods. Collect the signed artifacts and full envelopes for each supported entry type, including the parent index where applicable. Evaluate `tlog.VerifyCheckpointAndInclusion` and `verify.VerifyLeafCertificate` in the pinned `sigstore-go` v1.2.1 and the [Tinfoil trust source](../../internal/provider/tinfoil/sigstore.go) for reusable verification and authenticated root loading. Keep live root retrieval under `tlsct` and replay independent of the network. Do not trust roots supplied by the entry.

   [Venice entry 0017](../../internal/integration/testdata/current/venice_dstack/responses/0017_rekor.sigstore.dev_api_v1_log_entries_retrieve.body) contains DSSE hashes and signatures without the full envelope. Its signed entry timestamp (SET) and proof have different indexes. Preserve both index values when constructing the log entry. In the pinned library, the deprecated `tlog.NewEntry` copies the outer index into the proof. Test the distinct indexes through `tlog.ParseTransparencyLogEntry` before choosing the integration. Confirm the log's shard mapping and the source for complete signed subjects. Block dependent work if the required evidence cannot be obtained. Do not relax checks to retain a passing fixture.

   **2b.1 — Fix checkpoint authentication, [#167](https://github.com/13rac1/teep/issues/167).** [`verifyInclusionProof`](../../internal/attestation/rekor.go) uses the supplied root. Verify the checkpoint signature under the trusted key for that log and origin. Match its tree size and root to the proof and verify inclusion of the SET-authenticated entry in that tree. Check the index relationship under the authenticated shard rules. Keep SET and inclusion results distinct. Test a valid sharded entry, wrong log or key, missing or malformed checkpoint, inconsistent position, size or root and an invalid SET.

   **2b.2 — Fix signer authentication, [#164](https://github.com/13rac1/teep/issues/164).** `parseFulcioProvenance` reads identity claims from a parsed certificate. Verify the signing chain against trusted Fulcio roots at the authenticated signing time, including applicable certificate transparency and usage checks. Verify the artifact signature and bind its signed subject to the requested digest before accepting signer identity. For DSSE, verify the complete envelope against its recorded hashes and signature. `NoDSSE` cannot establish this binding. Keep explicitly pinned raw keys distinct from certificate identities.

   Test valid historical certificates, untrusted or expired chains at signing time, incorrect identities, absent envelopes, mismatched subjects and failed retrieval. For a signed OCI index verify the signed index digest, registry content and platform membership before [attributing a result to a child](../../internal/attestation/instances.go).

   **2b.3 — Fix entry selection, [#277](https://github.com/13rac1/teep/issues/277).** Trace entry selection through `classifyRekorEntry` and both signer factors. Require a fully verified signer authorized for that repository and tier. A provider-wide signer match cannot supply a missing component policy. Use the signed index path only after a successful empty direct search. Never turn a failed search or invalid direct evidence into index success.

   A GitHub OIDC issuer alone cannot establish signer identity. Test reordered entries, unlisted repositories, wrong signers, failed lookups and signed parent indexes with valid and invalid platform membership. Preserve the signed index lookup bounds and refusal rules.
   Apply the same verifier to [portable evidence](supply_chain_caching.md#2d-who-may-supply-the-cache). Treat a stored digest association only as a lookup hint. Compare live and replay decisions for incomplete envelopes, wrong subjects and missing trusted checkpoints. Require the same outcomes on cache import when that feature lands.

**Acceptance.** Run the handoff checks and production protocol paths against pinned vectors. Test stripped capabilities, substituted reply keys, modified clear fields, missing encryption confirmation, encrypted tool arguments ([#240](https://github.com/13rac1/teep/issues/240)), reasoning, streams and errors. Keep refusing unprotected free text in tool definitions, functions, prediction, JSON schemas, message `function_call`, `refusal` and `audio` before sending request bytes.

Body integrity does not provide confidentiality. Prove that no failure triggers a weaker protocol, plaintext, or an unauthorized retry. Report the limits of what the receipt proves about backend sampling ([#311](https://github.com/13rac1/teep/issues/311)).

## Phase 3 — Gateway compose policy and publication checks

Use [GatewaySources](../../internal/attestation/gateway_template.go) and update [measurement policy](../measurement_allowlists.md) and [ACI gaps](../attestation_gaps/aci_gateway.md) with each fix. Separate OS measurement reproduction from source publication, branch ancestry and the identity of the running binary. Check the dstack integrity assessment against the release evidence. Preserve shared verification under the owner's shutdown signal and timeout.

1. **3a — [#281](https://github.com/13rac1/teep/issues/281).** `checkGatewayOS` checks MRTD, RTMR1 and RTMR2. When `gateway_compose_template_allow` applies, also require a configured MRSEAM policy and membership. Test missing, mismatched and matching values. Refuse disallowed measurements before a GitHub request.
2. **3b — [#284](https://github.com/13rac1/teep/issues/284).** Replace the ambiguous `HEAD` comparison in `askGitHub` with an explicit branch reference from trusted verifier policy. Verify how the API resolves the reference.

   Test a tag or branch named `HEAD`, absent branch and valid publication. Update `gatewayComposeRuleDetail` in `internal/attestation/report.go` and test that it names the branch actually checked.

   **Point of discussion.** Identify the trusted release branch for each supported repository from its release policy and verify it against dated branch and commit references. Establish whether the supported repository needs a configurable branch. Avoid a new setting if a fixed trusted branch suffices. If branch can vary, include it in cache and shared work identity and reject invalid configuration at startup.
3. **3c — [#285](https://github.com/13rac1/teep/issues/285).** Prove both that the configured minimum is an ancestor of the candidate and that the candidate is an ancestor of the selected branch tip. Accept equality in either comparison.

   The [release workflow](https://github.com/Dstack-TEE/private-ai-gateway/blob/a4b52d3838054dd913fc31648904c03d979491e0/.github/workflows/gateway-release.yml#L18-L20) also accepts release tags. Confirm trusted ancestry separately.

   Check pagination against the current 1 MiB bound. Repeat short, long and divergent comparisons through the production client and verify completeness and credential requirements. Select a bounded proof supported by the API. Reject incomplete, malformed, divergent and oversized results.

   Test long histories and missing ancestors. Existence alone proves neither relation.
4. **3d — [#287](https://github.com/13rac1/teep/issues/287).** Add `internal/integration` coverage under `-race` using TLS test servers. Exercise configured templates through verification, shared first requests, cancellation of one waiter, owner shutdown, unrelated callers, confirmation and refusal expiry, ordinary 403 responses, actual rate limits and recovery.

   Count requests. Prove a refused or interrupted check cannot publish an authorization and cached confirmation cannot authorize another scope. Update [transport tests](../transport/testing.md).

**Point of discussion — [#312](https://github.com/13rac1/teep/issues/312).** Distinct commits can exhaust the shared GitHub quota despite coalescing. Assess observed demand, existing confirmation and refusal caches, rate-limit headers and the impact on other users of the same address. Defer any new cap until justified.

If adopted, account for actual outbound requests inside the shared operation and test independent progress and recovery. Never treat quota exhaustion as successful verification.

### Intermediate integration boundary

Review Phases 1–3 from `8c95fb7f` with all unsquashed fixes, source callers, prior findings and owning documents. Require completed 2b and 2e or an explicitly agreed scope change that preserves refused routes and tracks remaining work separately. Require `make check`, the focused replay and race tests and authorized `make integration` coverage. Resolve material findings before proceeding.

At **both integration boundaries**, require an independent [technical review](../workflows/review.md#documentation-and-plan-review) of the affected guides and [gap reports](#attestation-gaps-in-each-phase). Trace each changed teep claim to the file and function and each deployment or protocol claim to a dated capture or pinned revision. Check the attacker, gain, control and residual risk for each impact. Reconcile factor outcomes with reports, defaults and explicit overrides. Check that blocked work and missing coverage remain visible. Record the reviewed documents, evidence and remaining limits in the boundary checkpoint. Resolve unsupported claims and missing findings before proceeding.

Apply the [boundary workflow](../workflows/review.md) at both boundaries. Squash only local unpublished fixups after review converges, check empty `git diff <pre-squash-HEAD> HEAD`, rerun invalidated checks and independently review the resulting commits if squashed. Record final SHAs and evidence in the checkpoints.

## Phase 4 — Authorization reuse and request outcomes

[registry.New](../../internal/provider/registry/registry.go) gives Venice `AuthorizationKeyNone`, `UsesTLSBinding=false` and a single custom encryptor. [Shared report verification](../../internal/proxy/report_verification.go) already coalesces misses. The reason to migrate is to publish the verified key, report, route and validity as one generation while preserving the [transport contract](../transport/README.md).

Update the Venice guide and [retry](../transport/retries.md) and [testing](../transport/testing.md) references with each change. In 4b check the gap reports for claims about freshness, key rotation and workload changes during authorization reuse. Keep cache behavior and 4c quota handling in the transport and provider guides.

1. **4a — Request policy before migration.** Preserve one Venice inference attempt and one standalone probe. The [authorized path](../../internal/proxy/authorized_inference.go) can retry connection failures and recognized rejections.

   Keep permission to replay separate from invalidation in `authorizedRoundtrip`, `authorizedAttempt` and [KeyRejection](../../internal/provider/key_rejection.go). For [#151](https://github.com/13rac1/teep/issues/151), accept only documented rejection types for the actual route. Do not infer key rejection from status alone or error prose.

   Invalidate only the used generation on a recognized rejection, decryption failure or unchecked 2xx other than 200. Require fresh verification for subsequent use. Test one attempt even before response headers, encrypted streams, non-streaming replies, malformed rejections, redirects and late failures after replacement.
2. **4b — Admission and dispatch.** The registry sets `AuthorizationKeyNone` today. Select an explicit key kind for Venice and test `validateAuthorizationKey`.

   Start with `AuthorizationKey`, `UsesTLSBinding`, E2EE configuration and immutable route data. At the revision baseline Venice has neither a static route nor a resolver. Reuse the route decision from 1a. Keep the 1a.1 startup mapping and fresh-cache restart requirement. Repeat the same-model transition tests against the store and its shared operations. Test [route resolution](../../internal/proxy/route.go) and standalone selection against the configured authority.

   **Point of discussion.** Add a separate `AuthorizationScope` only if these cannot express key-only admission without ambiguity. Register any new capability for every provider with registry tests and lint coverage. Follow [#321](https://github.com/13rac1/teep/issues/321) even where the linter misses indirect name comparisons.

   Select the verifier, key type and encryptor consistently in serve and verify. Both current Venice formats use the custom encryptor. Introduce distinct protocol selection only when canonical support requires it.

   In `newAuthorization` and `loadAuthorization` require an authenticated encryption key and enabled E2EE for key-only admission. Keep explicit Venice `e2ee = false` on the report cache. Never admit unbound plaintext or select a client by testing for a missing identity.

   Require the pinned client and valid SPKI for TLS-bound routes, including routes that also use E2EE. Retain pooled TLS with CT for key-only Venice.

   Preserve the one-hour `AttestationCacheTTL` bound for dstack and compatibility responses. A compatibility `not_after` can shorten this interval but cannot extend it because REPORTDATA binds only the signing address and nonce. Reject absent or invalid required expiry.

   Enforce canonical key expiry before new requests without interrupting valid streams.

   Update `endpointHandler`, `handleReport`, `handleExploreAttest`, snapshots, diagnostics, `verify.Run` and `testStandaloneInference`. Keep `Pinned`, authority filtering for pinned routes and TLS guarantees separate from store admission. Preserve [Explore confirmation](../../internal/proxy/explore.go) from the request outcome per [PR 316](https://github.com/13rac1/teep/pull/316).

   Use the same admission decision in `runEvidence`, `evidenceVerifier.report`, `evidenceE2EEOutcome` and standalone probe dispatch. Route selection, NRAS admission and `E2EEConfigured` must work independently of `UsesTLSBinding`. Repeat the 1t transport tests and 1p refusal and single-probe tests for the migrated path.

   Require actual decrypted fields for confirmation. Never present successful decryption as proof of response origin. Keep diagnostics within the metadata allowlist.
3. **4c — Attestation HTTP 429.** Carry a validated `Retry-After` through attestation failure handling. Reuse the negative cache for provider and model in `verifyReportShared` and evidence scope in [loadAuthorization](../../internal/proxy/authorized_route.go).

   **Point of discussion.** The [Venice migration guide](https://docs.venice.ai/guides/features/e2ee-migration.md) describes an attestation quota of ten requests per minute per IP. Confirm which paths share the quota before changing cache scope. Compare the [30-second negative cache](../../internal/proxy/proxy.go) and attestation retries with the documented quota scope, dated 429 headers and recovery times. Distinguish account-wide limits from model limits before choosing bounds. Prevent an untrusted reply from disabling protection or extending refusal indefinitely. Keep the current failure policy for absent or invalid hints.

   Test seconds, HTTP dates, past and excessive values, overflow, concurrent misses, expiration and unrelated progress. Do not retry inference or extend key lifetime.

**Acceptance.** Exercise simultaneous dstack and compatibility requests under `-race`. Test cancellation, approval withdrawal, NRAS rechecks before publication, expiry, eviction, replacement, missing SPKI, unsupported endpoints and explicit E2EE opt-out. Check `/v1/tee/report`, Explore and verify for consistent results.

Assert no cross-model key reuse, stale publication, duplicate inference or invalidation of another generation. Check connection setup failures, progressing and stalled streams and unrelated models independently.

## Phase 5 — Canonical Venice ACI/1 service

**Blocked on Venice deployment evidence.** On 2026-12-24 the [Venice TEE guide](https://docs.venice.ai/guides/features/tee-e2ee-models) documented `https://api.venice.ai/api/v1/tee/attestation` with model and nonce. Requests with fresh nonces to `/api/v1/aci/attestation` and `/v1/aci/attestation` on the same authority both returned HTTP 404.

The 404 observations have no committed capture and remain unverified. At deployment confirmation, retain the documented authority, method, path, time and status with fresh evidence. The earlier checks cover only those paths on that host. They do not establish a domain change or exclude a separate canonical service. Do not send credentials to an inferred hostname.

Require a documented service authority, trusted model-to-format mapping and redacted captures of canonical evidence, v2.1 forwarding, session selection and receipts. Verify them against `spec/aci.md` and `spec/e2ee-v2.md` at the Phase 2 reference revision. Keep current compatibility support until an explicit deployment change.

Never probe and downgrade at runtime.

1. **5a — Session verification.** Assess [#302](https://github.com/13rac1/teep/issues/302) before sharing [ACI session handling](../../internal/provider/aci/session.go) across providers. Reject malformed lists in full.

   **Point of discussion.** The pinned ACI specification (§8.2 and Appendix B) treats unknown binding types as unenforceable. Obtain the extension specification and mixed session captures. Distinguish multiple binding alternatives within one session from separately selectable sessions. Determine whether teep can refuse the whole affected session while independently proving other sessions. Preserve the existing refusal until resolved. Never discard an entry silently or select an unsupported binding.

   Check [#303](https://github.com/13rac1/teep/issues/303) separately if Venice publishes that verifier type. Require full verification for each evidence type added. [PR 306](https://github.com/13rac1/teep/pull/306) resolved [#301](https://github.com/13rac1/teep/issues/301) for Phala Cloud.

   Do not copy its `aci_session_host_attested` waiver. In the ACI gateway assessment, distinguish session evidence from a fresh client challenge to the serving host. Check which GPU and host binding claims the selected sessions support.
2. **5b — Canonical route and receipts.** Enable the complete path in one coherent change. Bind the canonical keyset digest and client nonce through `ParseCanonical` and `StatementReportDataVerifier`.

   Require v2.1 and enforce the authenticated keyset lifetime. Reject a canonical route with `e2ee = false` before dispatch. Phase 4b's report-cache opt-out applies only to the earlier formats. Retain dstack for its designated routes. Scope `RouterEvidence` and `ACISessions` behavior to the immutable route.

   Keep authorizations model-specific unless the protocol proves which gateway evidence is safe to share. Never share model sessions, results or receipts.

   Treat upstream session evidence as a snapshot. Verify its own nonce binding without attributing the client's fresh gateway challenge to the upstream host. Verify sessions, pin the accepted set through `provider.aci_session_ids` and check actual use in the signed receipt. Use the route's authorized client in [receipt retrieval](../../internal/proxy/receipt.go). Require the matching model, keyset, request and response bindings.

   [Receipt verification](../../internal/provider/aci/receipt.go) compares the top-level model and checks the cited session and its time. It reads `upstream.verified.model_id` without matching it to the requested model. Obtain the provider's alias rules and establish a trusted mapping between the requested model, accepted session and upstream identifier before enabling the route. Do not assume the identifiers are identical.

   Require the signed `request.forwarded` event for successful aggregated requests (ACI §§7.4–7.5). A refusal before dispatch has no such event. Compare the received and forwarded hashes and document which rewrites the route permits. A difference alone does not identify what changed. Refuse a rewrite when the required binding cannot be established. Test missing forwarding evidence, permitted rewrites and refusals in both response modes.

   ACI §7.5 permits several attempts. Require the signed evidence to identify the attempt that served the response. Its required, verified event must bind the model and pinned session together, with the session valid at `served_at`. Reject ambiguous or contradictory results. Test mixed successes and failures in both orders and ensure separate events cannot jointly satisfy the check.

   Test a valid alias, an unknown alias and a correctly signed receipt with the expected top-level model but a different upstream model. Reject a missing or inconsistent binding. Record what remains a gateway assertion in [ACI gaps](../attestation_gaps/aci_gateway.md). Revisit the Venice assessment decision for alias and relay limits. Distinguish the signed model identifier from proof of the loaded weights.

   Replay the Phase 2e header, request hash and receipt tests with canonical Venice evidence in serve and verify. Require refusal before transmission if teep cannot reproduce the expected request hash.

   Reject a missing TLS identity wherever TLS binding applies.
3. **5c — Documentation audit.** Reconcile [API support](../api_support.md), the Venice guide, README files and all affected [gap reports](#attestation-gaps-in-each-phase) against source and fixtures. Compare dstack, compatibility and canonical results separately. Record default refusal separately from the two allowed echo failures under the explicit test policy below. Keep deployment and specification claims consistent with their cited revisions.

   For [#311](https://github.com/13rac1/teep/issues/311) distinguish the forwarded body hash from the sampling values applied by a backend. For [#317](https://github.com/13rac1/teep/issues/317) check affected factor names, counts, scope and defaults.

### Phase 5 validation with explicit configuration

A canonical report has no nonce echo. [Both echo checks](../../internal/attestation/report.go) fail even when the [canonical statement](../../internal/provider/aci/canonical.go) binds the client nonce and keyset. Venice enforces both by default. Keep these defaults. Complete Phase 5 only after demonstrating both default refusal and success under the following explicit operator policy.

- **Default controls.** With no TOML override, check that both `nonce_match` and `gateway_nonce_match` fail and block canonical service. Assert zero synthetic and user inference POSTs and no authorization publication. Run dstack and compatibility controls in separate processes with their normal policies. Test missing and mismatched required echoes.
- **Configured test.** Use a private test environment with fresh caches and only the test caller able to reach the listener, including Explore. Limit inputs to a trusted canonical authority and exact model. Use a private TOML file with `[providers.venice]`, `api_key_env = "VENICE_API_KEY"` and `e2ee = true`. Set `allow_fail` to the full reviewed `VeniceACIDefaultAllowFail` list plus only `nonce_match` and `gateway_nonce_match`. Check the exact list against the running revision. Include a credential-free example and the risks in the Venice guide.
- **Scope.** [`MergedAllowFail`](../../internal/config/config.go) replaces the defaults for every Venice format. Both ACI variants use `FormatACI1`. Never use this override for mixed traffic. Isolation limits test inputs only. A production deployment needs a trusted canonical-only route restriction before using this list. Keep the earlier formats on their own defaults.
- **Required evidence.** Keep both echo failures visible. Require successful gateway quote and client-nonce REPORTDATA verification, key custody, host-attested sessions, actual v2.1 decryption and a matching receipt. Enforce TLS identity wherever required. Test a wrong nonce in the signed statement, a substituted keyset, missing host evidence and invalid custody with the same TOML. Require refusal before inference or publication. Test receipt failures separately after transmission.

After deployment confirmation and live authorization, set `TEEP_CONFIG` to that file and `VENICE_CANONICAL_MODEL` to the confirmed model. Run both commands with the same environment.

```sh
go run ./cmd/teep verify venice --model "$VENICE_CANONICAL_MODEL"
go run ./cmd/teep serve
```

Exercise streaming and non-streaming synthetic chat through the isolated server. Record the effective policy, route, redacted captures and factor outcomes separately from default runs. Use production configuration loading in integration tests. Do not inject waivers in helpers or set `--force` or `--offline`. Clear the override before broader checks. Report configured success and default refusal separately at the final boundary. Neither a default change nor a repository rule change is required for this acceptance.

**Acceptance.** Require replay and authorized live integration for canonical and dstack routes. Test host-attested success, gateway-only refusal, missing sessions, malformed bindings, key substitution, downgrade attempts, missing request hash, receipt mismatch and failure for both streaming modes. Interleave models under `-race` and prove that one model cannot use another model's sessions or receipt.

Preserve the single-attempt policy.

## Final integration and plan removal

Review Phases 4–5 and all fixes under the [same boundary procedure](#intermediate-integration-boundary) as Phases 1–3. Repeat the independent gap review, including earlier claims affected by reuse or canonical service. Require `make check`, applicable integration and report evidence, and no unresolved material findings. If Venice remains blocked, keep the plan active or explicitly agree on a narrower scope and preserve outstanding work in a separate active plan.

Never mark unavailable checks as passed.

Keep this plan through validation and user review. Run an independent whole-changeset review of `git diff 8c95fb7f..HEAD` with prior findings, tests and owning documents under [planning](../workflows/planning.md). Resolve material findings and repeat the review within the [review limits](../workflows/review.md).

After all required reviews pass, check that every remaining limitation and allowed failure has an owner. Verify the [gap index](../attestation_gaps/README.md), provider links and evidence citations. Move required redacted captures into maintained fixtures and preserve cited public evidence or pinned sources, including independent lookups. Keep signed bytes intact. Update citations and rerun the affected offline checks against the retained evidence before removing superseded samples.

Move any remaining contracts into their owners. Update inbound links and dependent plans, remove superseded samples and this plan, then commit the cleanup. Check local links and `git diff --check`. Independently review the complete plan-free diff and confirm that each retained claim can still be checked without the plan.

## Separate enforcement proposals

Keep current defaults in this work. For any promotion obtain explicit authorization and submit a separate PR with live evidence that every relevant instance passes the factor under production policy. Record remaining failures in the provider gap guide.

- For `nvidia_signature` and `nvidia_nonce_client_bound`, require actual signature verification and binding to a client-generated nonce on every relevant instance. Payload presence alone is insufficient.
- For `e2ee_usable`, resolve [#278](https://github.com/13rac1/teep/issues/278) and demonstrate verified encrypted operation across applicable routes. A successful probe on one model cannot qualify the fleet.
