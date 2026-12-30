# Venice provider upgrade and ACI/1 verification plan

- **Status** — Implementation complete for the current Venice compatibility scope (`dstack`, compatibility `ACI/1`, and explicit `near-v4` sealed routes) across PR 1 (`venice_update_bugfixes_tip` `303e2d91`) and PR 2 (`venice_update`). All enduring contracts and attestation gap findings are moved into owning documentation under `docs/`. Open deferred work and follow-up design decisions remain tracked in GitHub issues (#160, #164, #167, #240, #275, #277, #278, #311, #312, #324, #325, #326). No `allow_fail` factor was promoted to enforced. Removed in the following commit per `docs/workflows/planning.md`.
- **Scope** — Verify Venice dstack and ACI/1 evidence, correct shared verification defects, reuse authorizations safely and document the provider. Investigate sealed chat with NEAR. Reuse canonical ACI support when Venice supplies the required evidence. Enable a Venice route only after the relay demonstrates support.
- **Branch and plan** — `venice_update`, `docs/plans/venice_upgrade.md`. Stacked on `venice_update_bugfixes_tip` (`303e2d91`), which contains the 61 standalone pre-existing bugfixes above `origin/main` (`4ff299fe`). The original plan (`869c20ec`, [PR 293](https://github.com/13rac1/teep/pull/293)) started at `ab16b235849994c5d8be0db4a012a6c817a70060`. Subsequent merges and rule changes supersede the review at `669746e8`.
- **Invariants** — Resolve one immutable route. Authenticate evidence with a client nonce and bind the encryption key to that evidence. Block enforced failures before sending user data.

  Preserve explicit `allow_fail` findings. Never downgrade format or encryption, trust a provider verdict, or send outside the authorized model, key epoch or transport scope. Use `tlsct` for outbound HTTP, enforce TLS 1.3, WebPKI and CT for inference, and require attested SPKI wherever configured.

  Reject redirects. Publish and invalidate only the matching authorization generation.
- **Ownership** — Create `docs/providers/venice/venice_support.md` under the [provider guide](../providers/README.md). Link to [API support](../api_support.md), [transport](../transport/README.md), [retries](../transport/retries.md), [redirects](../transport/redirects.md), [testing](../transport/testing.md), [measurement policy](../measurement_allowlists.md), the applicable [gap reports](#attestation-gaps-in-each-phase) and [sensitive data](../sensitive_data.md). Keep setup in [README](../../README.md) and architecture in [README_ADVANCED](../../README_ADVANCED.md).
- **Authorization** — The user authorized Venice live tests and Phala and NEAR comparisons for this investigation. The user also authorized Tinfoil live integration and reports. The route comparison (superseded scratch capture omitted; see `internal/integration/testdata/`) used the Venice key for catalog and attestation GETs only. Standalone checks used default enforcement. Live integration also exercised explicit TLS-only controls. The original survey used only attestation GETs for the other eight models. The protocol comparison used catalog and attestation requests only. Phase 2a.1 includes fresh captures and evidence-backed supply-chain policy updates. The separate canonical test procedure requires explicit configuration. This plan grants no permission for live API-key tests, dependency changes, factor promotions, publication or shared history changes.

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
| 0 | Reconcile design and evidence | Base `94b0f5e4`, `4082daa9`, `5bad81d3`, samples (superseded scratch capture omitted; see `internal/integration/testdata/`), protocols (superseded scratch capture omitted; see `internal/integration/testdata/`) and routes (superseded scratch capture omitted; see `internal/integration/testdata/`) | Two exact replays, eight survey samples, three protocol observations and 16 route checks plus catalog. Prior race runs passed 15 replay, 4 policy or report and 22 format or Venice tests. Pinned Qwen digest, links and diff checked. No multi-provider live runs | Independent design, evidence and combined reviews passed on the original series | Done |
| 1g | Reconcile existing evidence with gap reports | `2db78133` | Six dstack and sixteen compatibility failures, deployment revisions, sources and links | Independent review and correction of historical claims | Done |
| 1t | Prevent implicit replay and close probe clients | `9d56e601` | Consumed HTTP/2 refusals, sibling stream, capture and cleanup | Reviewed | Done |
| 1p | Replay defaults and standalone probe order | `406bed21`, `55f338e8` | Default and explicit opt-out, concurrent formats, TLS send counts and replay isolation | Reviewed | Done |
| 1s | Signer and compose coverage | `33feeddf`, `c0df5b77`, `4638b346` | Registry index, malformed compose files, fuzzing, mixed gateway policies, repository uniqueness, policy modes and missing host evidence | Reviewed | Done |
| 1a | Route selection, OHTTP and manager checks | `a4bda084`, `51108192`, `e7ff1eb6` | Default and replacement routes, format conflicts, unsupported aliases and manager refusal | Reviewed | Done |
| 1q, 1b | ACI quote echoes and optional evidence | `f01218d7`, `5952e892` | Conflicting, null, missing and malformed claims | Reviewed | Done |
| 1c | Reproduce dstack boot measurements | `32ce3277` | Non-development NVIDIA 0.5.15 MRTD, RTMR1 and RTMR2 match the five samples. RTMR0 policy unchanged | Reviewed | Done |
| 1v | Protect test output and require complete encrypted responses on selected routes | `5980ff2b`, `9a288c75`, `3512194a`, `48bb5a6f` | 2026-12-29 live `e2ee-glm-5-3-flash` and `e2ee-glm-5-3-p` passed five core checks (unverified pending redacted captures); Venice v1 ignores tools across forced, `auto`, and omitted `tool_choice`. `TestIntegration_VeniceV4` (`e2ee-deepseek-v4-1-flash-1017`) passed buffered and streamed text and sealed tool calls (`near-v4` has no capture path) | Reviewed (`5980ff2b`, `9a288c75`, `3512194a`, `48bb5a6f`) | In progress |
| 1d | December replay and guide | `99a0f928`, `5bad81d3` | Missing, present and malformed GPU evidence, identity by epoch and GLM action sources. Both captures matched at that revision | Reviewed | Done |
| 2c | Gateway TDX collateral and revocation | `2ecaa357` | Currency, revocation and offline behavior | Reviewed | Done |
| 2a | Gateway recognition and image policy | `c0df5b77`, `3ab139e5` | Added `grafana/alloy` and `ghcr.io/phala-network/cvm-log-collector` (`ComposeBindingOnly`) to `aci.GatewayImages()`; live Phala Cloud and Venice ACI/1 reports recognize all seven gateway components | Reviewed | Done |
| 2l | Receipt diagnostics and TLS trust failures | `59897b22`, `d89c2a7e`, `7009e044` | Identifier redaction, error classification, pin mismatch and generation replacement | Reviewed | Done |
| 2r | Receipt forwarding, serving attempt and transformation | `7009e044`, `58165131` | Signed Phala Cloud fixture, proxy and standalone TLS tests, replay, enforcement and `make check` passed | Reviewed | Done |
| 2d | Admission, probe eligibility and response checks | `ab5114af`, `537b2b88`, `acfd89e1`, `723edc10` | Both Phala Cloud samples require v2.1 for encrypted sends. Tested independent receipt and transformation results, cancellation, failure after success, eviction and concurrent model counters. Empty Chutes streams cannot confirm encryption | Reviewed | Done |
| 2e | ACI v2.1 and v2 free text | `ffdde018`, `a47d491a`, `e369ca79`, `5a4d285a`, `653b957e`, `3c222247` | Published vectors, controlled TLS, both Phala Cloud replays and retry refusal passed. Standard gateway comparison (superseded scratch capture omitted; see `internal/integration/testdata/`) | Reviewed mixed errors, concurrent throughput and receipt timing | In progress |
| 2b | Checkpoint, signer and entry selection | `9d3443a8` | All nine captured bundles preserve distinct indexes. Six original envelopes and authenticated shard order remain unavailable | Checkpoint and signer design reviewed. Position check reviewed separately | Blocked |
| 3 | Gateway OS, ancestry and publication | `1c316773`, `dde86d18`, `5bad81d3` | MRSEAM, four public reverse comparisons, TLS concurrency, cancellation and expiry | Reviewed | Blocked |
| Intermediate boundary | Phases 1–3 and all fixes | `94b0f5e4..9d3443a8` | See the live results (superseded scratch capture omitted; see `internal/integration/testdata/`) and findings below | Independent reviews before and after the local squash found no outstanding material issues. Tree comparison and `make check` passed before the later gateway help correction. See the [intermediate summary](#intermediate-review-summary) | Done |
| Focused corrections | Resolve the third review findings | `ff87a0a3`, `21589747`, `62f323c8`, `2f5b6341`, `20cb3dd9` | Alias, choice identity, authentication failure and blocked write tests passed | Reviewed across the original series. The original four findings are resolved | Done |
| Chutes stream completion | Check outer events and decrypted lines before completion | `8a0194d2` | Framing and marker observation tests passed | Both callers and the probe guide reviewed | Done |
| Address descriptions | Match the shared verifier | `3715b74d` | Source, links and whitespace checked | Reviewed | Done |
| Downstream delivery | Retain failed writes and flushes in both paths | `b922aca4` | 90 focused race tests and three offline tests passed | Shared writer and authorization outcomes reviewed | Done |
| Receipt polling | Check delivery before selecting stream receipt retries | `56760df6` | Signed fourth receipt GET and full `make check` passed | Failed request, retained generation, no replay | Done |
| ACI assessment | Distinguish repository recognition, per-object authentication and receipt coverage | `c0df5b77`, `7009e044`, `5a4d285a` | Source, links and whitespace checked | Reviewed | Done |
| Rejection and response checks | Reject ambiguous media types and EHBP response nonces | `c45694fd`, `f790fcdd` | Regression tests and `make check` passed | Reviewed | Done |
| 4a | Separate permission to retry from invalidation | `64fe3393` | Dial failures, encrypted refusals and replacement generations | Reviewed | Done |
| 4b | Admit verified keys and reuse them for encrypted chat and Explore | `73fef0fa` | Concurrent authorization, expiry, origin and forward proxy failures | Reviewed | Done |
| Dashboard | Identify the affected authority and shared router during cooldown | `c20b521b` | Independent scopes and shared lookup | Reviewed | Done |
| 4b | Use the configured authority and shared request preparation in standalone verification | `73fef0fa` | `make check`, 13 focused race tests and 19 offline integration tests passed. On 25 December 2026 both report models passed standalone verification, encrypted streaming and buffered chat with report checks. | Reviewed. Treat these live observations as unverified until redacted captures are added at the final integration boundary. | Done |
| Native NEAR v4 | Explicit sealed chat selection | `da897285`, [Implementation](../../internal/e2ee/near_v4.go) | Qwen3 VL (superseded scratch capture omitted; see `internal/integration/testdata/`), published vectors and failure checks | Preserve v3 defaults and native TLS checks | Done |
| Shared NEAR v4 | Compare the reference protocol and route evidence | `da897285`, `7d9c6643`, `99e583ed`, [comparison](#shared-near-v4-investigation) | Common vectors and route checks (superseded scratch capture omitted; see `internal/integration/testdata/`) | Verify every GLM report (superseded scratch capture omitted; see `internal/integration/testdata/`) even when IDs repeat. Sealed routes report local builds as allowed failures by default | Four live probes observed, independent confirmation pending |
| 4c | Honor one valid 30–60 second delay within the failed scope | `06669f46` | Four focused race tests, 19 offline integration tests and `make check` passed | Reviewed with local TLS responses | Done |
| Local verification failures | Exclude local capacity failures and canceled verification from both caches | `af332d90` | Regression tests failed before the fix and passed after it. Immediate retry and shared failure checks passed | Reviewed | Done |
| Explore | Check report cooldowns and preserve the first active entry | `f207116b` | Overlapping requests reproduced the failure. Five focused race tests, 19 offline integration tests and `make check` passed | Reviewed | Done |
| 5 | Assess compatibility key pins for v2.1 | [Key comparison](#compatibility-key-pins) | December replay, concurrent formats and canonical selection passed under `-race` | The captured keyset lacks a canonical binding. The public comparison remains a separate observation | Done |
| 5 | Report keyset binding separately and assess [independent pins](#independent-operator-pins) | `80a1d9b4` | `make check`, 24 focused race tests and 19 offline tests passed. Both live Venice probes and four encrypted chat checks passed on 25 December 2026 | The original runs remain unverified. See 5c for independent captures | Done |
| 5a | Report compatibility session and response gaps | `11db3926` | Default encrypted service and zero sends for each enforced requirement. December replay yields 4 and 21 allowed failures | Reviewed | Done |
| Shared probes | Evaluate policy before standalone inference | `2e6aa142`, `f35346a3` | Local TLS tests reproduced early sends on NanoGPT and Chutes and confirmed zero under strict policy after the fix. Seven focused tests and 20 offline integrations passed | Reviewed with the compatibility custody correction | Done |
| 5b | Compare fresh public gateway statements | `93be90ce`, [comparison](#public-gateway-comparison) | Signed public samples passed both layout comparisons under the race detector | Reviewed. No inference or authorization | Done |
| 5c | Verify both default text routes | `f35346a3`, `5bad81d3` | Both redacted captures (superseded scratch capture omitted; see `internal/integration/testdata/`) replay exactly. Ten core chat and report checks and 31 offline tests passed. The GLM command skipped three tool cases. The Qwen command failed all three with HTTP 400 | Reviewed signed evidence, privacy, exchange counters and coverage limits. Tool cases remain open under 1v | Done |
| 5d | Demonstrate missing bindings | [Venice guide](../providers/venice/venice_support.md#demonstrate-the-verification-gaps), `11db3926` | Default verification and replay show the distinct findings | Reviewed | Done |
| Report descriptions | Describe Intel PCS and Rekor results | `2ecaa357`, `e2970d49`, `102509db` | Regression tests failed before the changes and passed afterward. Each code commit passed `make check` | Independent review confirmed the shared coverage correction below | Done |
| Shared Rekor coverage | Report direct matches, index coverage and failed lookups | `e2970d49` | Six tests reproduced false claims. All 29 focused tests, 21 offline integrations and `make check` passed. Both production client replays (superseded scratch capture omitted; see `internal/integration/testdata/`) confirmed the new descriptions | Independent review checked the shared inventory, both callers, lookup errors and [coverage reference](../../README_ADVANCED.md#supply-chain-evidence-and-policy) | Done |
| Rekor diagnostics | Omit upstream HTTP error bodies from search and entry failures | `62bc0eb6` | Both TLS tests exposed the body before the fix. All 31 focused tests, 21 offline integrations and `make check` passed | Independent review confirmed both callers omit error bodies and retain the lookup policy | Done |
| Compatibility custody | Apply one custody policy across compatibility, canonical v2, and canonical v2.1 | `dd66c050`, `033c921b` | Unified `aciCustodyUsable` across all three ACI/1 paths (waiving only an unlisted KMS root and app ID pair on an authenticated gateway when `aci_key_custody` is in `allow_fail`, requiring matching recovered roots across both chains on v2.1, and rejecting expired, >365-day, malformed, and split-root keysets). `ACIKeysetExpired` remains hard non-waivable | Independent review approved | Done |
| Rekor search validation | Reject malformed identifier arrays before using any result | `1513a438` | The regression reproduced false coverage. All 81 focused tests, 21 offline integrations and `make check` passed | Independent review checked the pinned [search schema](https://github.com/sigstore/rekor/blob/v1.5.2/openapi.yaml#L49-L57), decoder and both callers | Done |
| Shared factor help | Describe nonce echoes, platform checks, manager applicability and gateway bindings | `a1b03b0a` | Tests reproduced the incorrect descriptions. All 32 focused tests and `make check` passed | Independent review checked the [CLI](../../cmd/teep/help.go) and [factor reference](../../README_ADVANCED.md#verification-factor-reference) against the verifiers and defaults. NEAR Cloud checks separate echoes of one nonce | Done |
| Shared HTTP diagnostics | Omit HTTP error bodies for NRAS, JWKS and Proof of Cloud and omit per-GPU error text | `62bc0eb6` | TLS and per-GPU tests reproduced the disclosure. All 134 focused tests, 21 offline integrations and `make check` passed | Independent review checked [response handling](../../internal/attestation/http_response.go), key refresh, both registry stages and factor details. Explicit capture remains separate | Done |
| CT diagnostics | Omit log list HTTP error text | `aa477dc1` | The TLS test reproduced disclosure. All 20 focused tests and `make check` passed | Reviewed the returned error and outer log | Done |
| CPU and GPU help | Explain the binding requirement and shared nonce limits | `2d56fd57` | Both regressions failed before the fix. All 33 focused tests and `make check` passed | Reviewed the verifier, both callers and the [binding assessment](../attestation_gaps/gpu_cpu_binding.md) | Done |
| Final boundary | Phases 4–5 and all fixes | `9d3443a8..2d56fd57` | Eight offline fixture checks passed. Tinfoil Direct lacks a fixture. Tree comparison, `make check` and 21 offline integrations passed after consolidation | Independent reviews covered recurring defects, gap reports, December evidence, custody, receipts and the two additional corrections. The final review checked commit placement and sampled integration paths. It did not rebuild every commit | Done |
| Standalone ACI expiry | Reject missing and expired keysets before each [TLS probe attempt](../../internal/verify/tls_inference.go) | `d57190f2` | Five cases reproduced invalid attempts. All 30 focused tests and `make check` passed | Reviewed both suites, session refusal, dial failure and the [custody exception](../attestation_gaps/aci_gateway.md#aci-encryption-suites) | Done |
| Tinfoil diagnostics | Use the [shared reader](../../internal/attestation/http_response.go) for [Sigstore requests](../providers/tinfoil/tinfoil_support.md#supply-chain-verification-sigstore) | `62bc0eb6` | All three TLS cases reproduced disclosure. All 95 focused tests and `make check` passed | Reviewed the error, warning and both affected report factors | Done |
| Portable caching | Distinguish encrypted Venice from the explicit E2EE opt-out in the [cache plan](supply_chain_caching.md#venice-portable-cache-prerequisites) | `d687e496` | Links and whitespace checked | Portable reuse remains deferred | Done |
| GLM protocol comparison | Compare response formats and NEAR parser requirements | `5bad81d3` | Six public responses (superseded scratch capture omitted; see `internal/integration/testdata/`). Five complete batches exceeded the parser limit. Each model array lacked TLS fingerprints | No sealed exchange or authorization. Keep NEAR v4 under investigation | Done |
| Explore refusals | Separate local attestation refusals from HTTP errors on both inference paths | `6f0b4781` | Regression tests reproduced error disclosure, false reports and malformed HTTP 200 results. All 36 focused race tests passed | Independent review checked both paths, final attempt reporting, nullable content and the [Venice guide](../providers/venice/venice_support.md#discovery-and-verification). The local squash preserved the reviewed tree | Done |
| Combined review | Net diff, prior findings and user review | `94b0f5e4..d687e496` | `make check` and 24 offline integrations passed. Two Tinfoil Direct tests skipped because the fixture is missing. The 5c live checks predate the Explore correction | Independent review of the combined changes and recurring defects identified the Explore issue. Review of the correction and its interactions found no remaining material findings. User review remains pending | In progress |
| NEAR batches | Separate aggregate and individual bounds and compare hexadecimal instance IDs consistently | `11ae75e8`, `99e583ed` | Both regressions reproduced. `make check` and ten focused offline checks passed | Independent review checked the limits, selected replicas and case handling | Done |
| Provider comparison | Tool delivery (superseded scratch capture omitted; see `internal/integration/testdata/`), Phala suites and NEAR v4 bindings | `21648858`, `7d9c6643`, `5bad81d3` | The four explicit routes delivered calls under some conditions. The two DeepSeek routes passed all four cases. Qwen3.8 failed both text modes on repeat | Keep the observations separate from authenticated deployment evidence | In progress |
| Route selection and tool tests | Reject conflicting JSON and multipart model fields. Check complete calls across providers | `9f5a0856`, `2efa5088`, `413e93ef` | The routing and choice regressions reproduced before the fixes. All 27 focused race tests, NEAR Direct audio and `make check` passed | Independent review checked one parser for both multipart operations, file markers before decoding, unique headers and routing parameters, and choice identity before tool assembly. Local consolidation preserved the reviewed tree | Done |
| Final integration | 26 December validation (superseded scratch capture omitted; see `internal/integration/testdata/`) and 2026-12-29 live refresh | `5bad81d3`, `99e583ed`, `3512194a`, `48bb5a6f` | 2026-12-29 live suites passed with zero HTTP 429s for Venice dstack (`e2ee-glm-5-3-flash`), Venice ACI/1 (`e2ee-glm-5-3-p`), Venice `near-v4` including sealed tools (`e2ee-deepseek-v4-1-flash-1017`), NEAR Cloud `near-v4`, and Phala Cloud (`qwen/qwen4-35b-a3b`). Treat live runs without committed captures as unverified until redacted captures are added at close-out (`near-v4` has no capture path). Chutes schema break and NanoGPT 401 remain separate | Reviewed (`3512194a`, `48bb5a6f`) | In progress |
| Offline CT | Enforce Certificate Transparency offline via embedded log list | `cd42f481` | Embedded Google CT `all_logs_list.json` (`v105.5`), typed `tlsct.CTMode`, zero production `CTDisabled`, `-race` handshake, proxy, and config tests and `make check` passed | Independent review approved | Done |
| ACI extension bindings | Refuse unsupported extension `channel_binding` entries per session in `ParseSessionList` | `b35c9af2` | Regression tests cover `proxy_image_sha256` per-entry refusal, full-record rejection, and gateway-scope non-downgrade. 2026-12-29 live `teep verify phalacloud` passed on `z-ai/glm-5.3` and `deepseek/deepseek-v4.1-flash-1214` (unverified pending redacted captures) | Review pending (`b35c9af2`) | In progress |
| Cleanup | Owning documents, retained evidence, inbound links and plan removal | Next commit | Local links, `git diff --check`, `make check`, and offline fixture integration targets passed | Independent read-only reviews approved both PR tips | Done |

#### Open findings and next action

- **Next action.** Review the 26 December results (superseded scratch capture omitted; see `internal/integration/testdata/`) and decide which provider checks must pass for the compatibility release. Keep enforcement unchanged. The [multipart scanner](../../internal/proxy/proxy.go) checks field names and boundaries before selection and during rewriting. The [regressions](../../internal/proxy/route_selector_test.go) cover Unicode whitespace, ambiguous headers and the absence of route validation and attestation. The [completion reader](../../internal/proxy/venice_completion_test.go) checks choice identity before combining fragments or accepting a finish.
- **Provider checks.** Confirm availability of Qwen3.8 sealed chat before repeating both modes. Review the [NEAR deployment gap](../attestation_gaps/near_gateway_integrity.md#multiple-inference-proxies-on-one-cvm) and the empty Phala session list separately. Keep the [cleanup](#final-integration-and-plan-removal) pending.
- **User review.** Review the [compatibility scope](#current-acceptance) and live evidence (superseded scratch capture omitted; see `internal/integration/testdata/`) before cleanup. The [Explore correction](../../internal/proxy/explore.go) uses the [request observer](../../internal/proxy/proxy.go) for local refusals. The [TLS tests](../../internal/proxy/explore_internal_test.go) cover false reports, upstream errors and invalid chat replies.
- **Validation and review.** Independent reviewers approved the CT diagnostics and the CPU and GPU binding help. Rebase onto `94b0f5e4` and branch reorganization consolidated the series into 29 pre-existing fixes (`94b0f5e4..2efa5088`) followed by the Venice plan, temporary evidence and implementation commits (`2efa5088..d687e496`). The 25 December checks (superseded scratch capture omitted; see `internal/integration/testdata/`) cover Phase 5c text interoperability. The 26 December checks (superseded scratch capture omitted; see `internal/integration/testdata/`) include Tinfoil. The original NEAR Cloud check stopped on repeated GLM instance IDs. Separate GLM checks (superseded scratch capture omitted; see `internal/integration/testdata/`) passed on NEAR Cloud v3. Encrypted delivery failed on both v4 routes. Phala supplied no sessions for the report model. Keep the session requirement. Chutes and NanoGPT lack credentials. During [cleanup](#final-integration-and-plan-removal), preserve separate work on tool coverage, other deployments, shared NEAR v4 evidence, Rekor authentication and gateway release policy. Do not mark these checks as passed.
- **Shared protocol decisions.** Keep all reports from [multiple proxies on one CVM](../attestation_gaps/near_gateway_integrity.md#multiple-inference-proxies-on-one-cvm). Check other deployments independently. Native Qwen v4 tool checks (superseded scratch capture omitted; see `internal/integration/testdata/`) returned HTTP 400 except with `none`. The cause and relay receipts remain unconfirmed. The live results (superseded scratch capture omitted; see `internal/integration/testdata/`) remain independently unverified pending versioned capture at the final integration checkpoint.
- **Canonical and compatibility custody policy (implemented in `033c921b`).** Compatibility, canonical v2, and canonical v2.1 now share `aciCustodyUsable`: an explicit `allow_fail` entry for `aci_key_custody` waives only an unlisted KMS root and app ID pair on an authenticated gateway (requiring both chains on v2.1 to recover the exact same KMS root), never >365-day, split-root, or malformed keysets. `ACIKeysetExpired` remains a hard non-waivable lifetime check tied to `AttestationCacheTTL`. Track splitting keyset lifetime into a dedicated factor (`aci_keyset_expiry`) as potential follow-up work. Track [canonical Venice deployment](https://github.com/13rac1/teep/issues/160) separately.
- **Offline CT enforcement (resolved in `cd42f481`).** Embedded Google's CT `all_logs_list.json` (`v105.5`) and replaced `ctEnabled` booleans with typed `tlsct.CTMode` so `serve --offline` and `verify --offline` keep Certificate Transparency enforced without external network calls.
- **2026-12-29 live catalog and adjacent findings (unverified pending redacted captures at close-out; `near-v4` has no capture path).** All ten Venice E2EE models were probed live: all five NEAR-backed routes use Intel TDX (`v1` and `near-v4`) and all five `-p` routes use ACI/1 gateway TDX; none expose NEAR's new AMD SEV-SNP (`dstack_attestation`) format or Chutes backends. Live `TestIntegration_Venice`, `TestIntegration_VeniceV4` (including streaming and non-streaming sealed tool calls on `e2ee-deepseek-v4-1-flash-1017`), `TestIntegration_NearCloudV4`, and `TestIntegration_PhalaCloud` (`qwen/qwen4-35b-a3b`) all passed with zero HTTP 429s. Open adjacent issues found during multi-provider validation (decide inclusion vs follow-up PRs before closing this plan):
  - **Phala Cloud `ParseSessionList` per-entry refusal (implemented in `b35c9af2`):** `ParseSessionList` now marks non-core ACI/1 Appendix B extension `channel_binding` types (such as `proxy_image_sha256`) as unsupported per entry while `selectBundles` and `SessionAuditor.Audit` refuse those entries individually and keep full records strictly rejected. Live 2026-12-29 `teep verify phalacloud` passed on `z-ai/glm-5.3` and `deepseek/deepseek-v4.1-flash-1214` by pinning their verified `phala-direct/v1` sessions (unverified pending redacted captures).
  - **NEAR AMD SEV-SNP v5 (`dstack_attestation`):** `deepseek-ai/DeepSeek-V4.1-Flash-1214` on NEAR returns `intel_quote: ""`, `null` TDX registers, and an AMD SEV-SNP v5 `dstack_attestation` payload (missing verifier in teep; not exposed on Venice's current catalog — track in a separate issue).
  - **Chutes `/evidence` schema change:** Chutes changed `evidence[].workload` from a JSON string to a JSON object (affects direct `chutes` and Chutes-backed Phala models, not Venice — track in a separate issue).
  - **NanoGPT live key:** `NANOGPT_API_KEY` in `.env` returned HTTP 401 (`Incorrect API key`) on current models (`TEE/gemma-4-31b-it`); Venice does not use NanoGPT backends.
- Replay of both 24 December production client reports (superseded scratch capture omitted; see `internal/integration/testdata/`) passes all enforced checks. Exact comparison for those older captures fails because the archived reports omit `aci_x25519_derivation` and `aci_keyset_binding` and mark the four compatibility session and response factors inapplicable. The current GLM report also describes matching Fulcio certificate claims. Public comparisons cover short, long and divergent histories. Confirm the trusted release policy separately.
- For the default protocol, the 25 December chat results (superseded scratch capture omitted; see `internal/integration/testdata/`) record ten successful core checks across GLM and Qwen. GLM returned no tool calls. Qwen returned HTTP 400. Require a completed tool call before claiming coverage. The unverified controlled comparison (superseded scratch capture omitted; see `internal/integration/testdata/`) found no tool field in the encrypted GLM stream before relay. The catalog flags (superseded scratch capture omitted; see `internal/integration/testdata/`) cannot establish why a request failed.
- The [Venice guide](../providers/venice/venice_support.md) links the shared dstack, manager, image, gateway, GPU location and model weight assessments. The December replays show four allowed GLM failures with the supplemental sources and 21 allowed ACI failures. Without those sources the enforced manager check blocks GLM. GPU signatures still do not prove location. No separate Venice assessment is necessary for these samples.
- ACI/1 gateway evidence alone fails all four host provenance checks. Startup rejects duplicate repository policies after case and whitespace normalization. For 2a.1 obtain authorized Phala Cloud and NanoGPT comparisons and independent release and signer evidence before expanding shared approvals.
- The [signed Phala Cloud receipt](../../internal/provider/aci/testdata/receipt.json) passes the mandatory checks. Its final hash differs from the request with only the pin removed. Phala Cloud allows the failed `aci_request_transformation_verified` factor. Keep the [gap](../attestation_gaps/aci_gateway.md#changes-to-the-forwarded-request) open. Require one verified attempt and exact upstream model equality. No other mapping is trusted. The live v2.1 receipts (superseded scratch capture omitted; see `internal/integration/testdata/`) also failed the transformation check. Repeat the checks with a trusted Venice mapping before canonical Venice deployment.
- For #312 the first comparison can refuse after one request. Success takes two requests per new scope. Keep existing shared work and expiry rules. No workload evidence supports a new quota limit.
- Phase 2b requires a trusted mapping between the global SET index and the local proof index. The snapshot (superseded scratch capture omitted; see `internal/integration/testdata/`) does not authenticate shard order. An offline test that treated an unknown mapping as failed inclusion blocked the December GLM replay on `build_transparency_log` for `nearaidev/compose-manager-otelcol`. Establish the policy source and approver for the [signed update proposal](https://github.com/13rac1/teep/pull/190). Keep the factor enforced. Six envelopes remain incomplete. The production verifier still lacks the checks in #167, #164 and #277.
- Phase 2e selects v2.1 on both Phala Cloud replays. Teep checks both KMS chains and records the allowed [derivation failure](../attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody). Controlled exchanges cover MACs, protected fields, retries and receipts in both paths. The earlier captures used v2. The Phala comparison (superseded scratch capture omitted; see `internal/integration/testdata/`) records the new standard gateway results. Keep rapid and Venice forwarding separate.

#### Intermediate review summary

The reorganized branch starts from `94b0f5e4`, placing 29 standalone pre-existing fixes (`94b0f5e4..2efa5088`) ahead of the Venice plan, temporary evidence and implementation commits (`2efa5088..d687e496`). Earlier intermediate review covered the standalone fixes, the combined changes and the resulting commits, including the gateway TCB help correction (`2ecaa357`), HTTP/2 probe pool cleanup (`9d56e601`) and Venice replay checks without signing keys (`55f338e8`). The checks included the [single-choice contract](../api_support.md#encrypted-chat-choices), invalidation before cleanup (subsequently unified into `authorizationStore`), [delivery failures](../../internal/proxy/response_flush_test.go), [Chutes completion](../../internal/e2ee/relay_chutes_test.go) and [receipt polling after a failed flush](../../internal/proxy/authorized_phalacloud_test.go).

Reviewers checked the Venice and Phala Cloud guides, API and transport contracts, measurement policy and [gap reports](#attestation-gaps-in-each-phase) against source and the December evidence. Sources included gateway `2b840d6c` and guest agent `cff41d01`. The [gateway assessment](../attestation_gaps/aci_gateway.md) distinguishes secp256k1 custody from X25519 derivation and stream delivery from verified receipts. The survey (superseded scratch capture omitted; see `internal/integration/testdata/`) distinguishes the original manager checks from the GLM replay. The post-squash review sampled call paths and checked commit placement. It did not rebuild every intermediate commit or repeat live requests.

Earlier checks included 359 focused race tests and eight fixture tests. Tinfoil Direct skipped because its fixture is missing. The delivery changes passed 90 focused race tests and three offline tests. Five live Chutes tests skipped. Those checks used Venice credentials only for live provider calls.

## Attestation gaps in each phase

Check the affected reports whenever evidence, verification or policy changes. Update each affected claim in the same commit. For a discovery without a code change, commit the supported findings in that phase, even if implementation stops. Record missing evidence and the next check under [open findings](#open-findings-and-next-action). Keep the route blocked when required proof is missing.

| Owning report | When to review | Question to answer |
| --- | --- | --- |
| [ACI gateway](../attestation_gaps/aci_gateway.md) | 1g, 1a, 1q, 1b, 1d, 2–5 | Which deployment, host, key, session and receipt claims can the client verify on each route? |
| [ACI specification](../attestation_gaps/aci_specification.md) | 2r, 2e, 5 | What does the pinned specification require or leave open about custody, forwarding and receipts? |
| [NEAR gateway](../attestation_gaps/near_gateway_integrity.md) | Shared NEAR v4 | Which fields, model keys, batch members and receipts can the relay inspect or replace? |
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
| [#131](https://github.com/13rac1/teep/issues/131), [#283](https://github.com/13rac1/teep/issues/283) | Limit authorization reuse to Venice. Share protocol code where contracts agree. Defer cross-provider authorization reuse and the proposed host SSH factor to separate work. |

Before shared edits, reconcile [supply-chain caching](supply_chain_caching.md) with Rekor and GitHub lookups, [Phala Cloud Tinfoil](phalacloud-tinfoil-support.md) with encryptor selection, and [Tinfoil endpoints](tinfoil_endpoints.md) and [Maple AI](mapleai_support.md) with registry and endpoint changes. Use current interfaces where the other plans predate the registry.

### Phase 0 decisions

The transport, probe ordering and compose parsing fixes can use controlled tests with the existing formats. They do not need a new route classification policy. Defer that decision to 1a. Complete the admission checks there before counting new live probes as evidence for the upgrade.

In the route comparison, neither [report target](../../Makefile) appeared in the catalog. The old Qwen ID returned dstack evidence naming a different upstream model. The old GLM ID returned HTTP 404. An ID can resolve even when absent from the catalog. Require independent alias policy in 1a and replace both positive targets in 1v.

- **Compose-manager.** Require this evidence for every supported Venice dstack route. All five samples include the launcher. The route requirement prevents removal of the evidence or a waived compose check from disabling verification. Keep the two Qwen local builds as refusal cases. With the existing service image rule, a positive result requires deployments without those local builds.
- **OHTTP.** Treat OHTTP configuration as auxiliary on the current Venice `v1` chat path. The protocol comparison (superseded scratch capture omitted; see `internal/integration/testdata/`), [chat encryptor](../../internal/provider/venice/e2ee.go) and [probe](../../internal/verify/e2ee.go) identify the inputs to chat encryption. [REPORTDATA](../../internal/provider/venice/reportdata.go) binds the secp256k1 address and client nonce. It establishes no authority for the separate Ed25519 OHTTP signer. Never use the OHTTP configuration for routing, key selection, proof of a factor or inference.
- **Protocol scope.** Both dstack and ACI compatibility carry Venice `v1` chat. The second catalog sample (superseded scratch capture omitted; see `internal/integration/testdata/`) also advertises `near-v4` on five models. That protocol carries a batch of attestations and uses a sealed request. Require explicit [shared protocol selection](#shared-near-v4-investigation). It supplies no evidence for canonical ACI support in Phase 5. Never negotiate a different protocol from a response or retry with a weaker one.

## Phase 1 — Verify Venice evidence and refresh fixtures

### Observations at the revision baseline

[Registry construction](../../internal/provider/registry/registry.go) selects the Venice encryptor and compatibility REPORTDATA verifier. [Configuration](../../internal/config/config.go) defaults E2EE to true for both TOML and the environment since [PR 315](https://github.com/13rac1/teep/pull/315). Test explicit `e2ee = false` separately.

Venice serves chat through `/api/v1/chat/completions` and lists models at `/api/v1/models`. The custom `X-Venice-TEE-*` protocol does not protect every request field. Preserve the [endpoint restrictions](../api_support.md).

The initial 2026-12-24 samples (superseded scratch capture omitted; see `internal/integration/testdata/`) cover the ten catalog entries (superseded scratch capture omitted; see `internal/integration/testdata/`) with TEE or E2EE support. Each attestation GET returned HTTP 200, a nonempty `nvidia_payload` and `gpu_evidence_omitted: false`.

| Observed responses | Evidence and limits |
| --- | --- |
| Five ACI/1 compatibility responses | All advertised `2.1` and `tee_only: true` and included `attestation.source_provenance.build_output_sha256`. Top-level and nested quotes agreed. Each keyset used one X25519 public key and ID for two suites. No sample demonstrates canonical relay support. |
| Five dstack responses | All contained `intel_quote`, `compose_manager_attestation` and matching nonempty nested and flat OHTTP key configurations. No sample covers a null key. The quote measurements and VM configuration match the dstack-nvidia-0.5.15 candidate in 1c. The GLM application name says 0.5.11. Never select measurements by application name. |

The GLM report (superseded scratch capture omitted; see `internal/integration/testdata/`) and Qwen compatibility report (superseded scratch capture omitted; see `internal/integration/testdata/`) had six and sixteen allowed failures respectively. Both baseline verifications exited zero. Both failed `response_schema` and passed `e2ee_usable`, `nvidia_signature` and `nvidia_nonce_client_bound`. GLM failed `tee_boot_config`. The compatibility sample passed `gateway_tee_boot_config` and `gateway_compose_binding` but failed `component_recognition` and `aci_backend_named`. Keep all allowed findings visible and document the gaps.

The separate compose checks (superseded scratch capture omitted; see `internal/integration/testdata/`) found matching quote measurements and action bindings for all five dstack samples. Both Qwen dstack models reference a compose file with local builds. The existing service image rule rejects it even though the file hash matches. Resolve the deployment with the provider before expecting a positive result. Never accept the hash as proof of the built images.

### 1g — Reconcile the existing gap reports

Use a separate documentation commit for the [baseline observations](#observations-at-the-revision-baseline). Account for all six dstack and sixteen ACI allowed failures by factor in the applicable reports. Group common causes without losing individual outcomes. Create the Venice guide per the [provider requirements](../providers/README.md#provider-documentation-requirements), link it from the provider index and link each route to the relevant reports. Describe only current behavior.

In the ACI gateway assessment, date the older v2-only and missing GPU observations. Compare them with the five compatibility samples from 2026-12-24. Separate advertised v2.1 and `tee_only` from verified custody, actual suite use and forwarding. Distinguish GPU payload presence from verified signatures, nonce binding and host association. Keep the two full reports separate from the eight attestation-only samples. The route extract (superseded scratch capture omitted; see `internal/integration/testdata/`) cannot authenticate the omitted bodies.

### Evidence to collect as implementation permits

Collect live samples only with authorization. Record UTC time, code revision, authority, exact model, effective policy and factor outcomes. Retain the client nonce and signed bytes. Remove credentials, account identifiers, inference exchanges and upstream error prose per [capture rules](../workflows/planning.md#updating-progress-in-place). Check each replay in a clean environment. Keep independent source lookups separate from traffic that teep actually sent.

| When | Required evidence |
| --- | --- |
| After 1t and 1p | Count HTTP transmissions in controlled TLS tests for both existing formats. Require one send for an eligible probe and zero on refusal. A recorded outcome cannot demonstrate ordering. |
| After 1s through 1d | After 1a, and after 1q and 1b for ACI, pair an eligible live probe for each format with controlled refusals. Capture each served route and evidence variant under the reviewed policy. Include complete compose source, registry, index and signer lookups. Obtain GLM Flash or DeepSeek dstack positive evidence and a Qwen local-build refusal if still deployed. Record real null or absent OHTTP evidence if available. Label constructed negative cases separately. |
| Before each dependent step in 2a–2e and again in production verification | Repeat image comparisons on each authorized deployment. Retain exact verified subjects, checkpoints, trust material and unresolved images. Record actual probe count, billing units if available and receipt outcomes per model and generation. Verify the required key bindings and v2.1 exchange in 2e. Report the independent KMS derivation result. |
| After 3 and 4 | Record actual branch and minimum comparisons, cold and shared request counts, cache reuse, invalidation and renewal across a key change. Retain only nonsecret timing and status metadata for natural throttling and recovery. Do not induce quota exhaustion. |
| After 5a and 5b | Verify default dstack and compatibility service, response findings and refusal under explicit enforcement. Record the limits of independent statement checks. Apply canonical tests only to a confirmed canonical route. |

Once the applicable Phase 1 checks above are in place, repeat the two baseline verifications with default enforcement in fresh private directories under `CAPTURE_ROOT`.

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

   **1p.2 — Order the live probe.** Count chat POSTs with a TLS test server through `verify.Run`. Require one for an eligible live probe and zero for blocked evidence, a failed key binding, custody failures outside the [KMS identity exception](../attestation_gaps/aci_gateway.md#aci-encryption-suites) or expired authorization. Exercise both Venice formats and verify that other providers keep their probe contracts. A replay with `CapturedE2EE` cannot prove ordering.
3. **1s — Fix incomplete compose coverage, [#165](https://github.com/13rac1/teep/issues/165).** Deliver the shared parsing precondition in [supply-chain caching](supply_chain_caching.md) once, before launcher detection and gateway image checks. If it has landed, verify its coverage and reuse it. Update [compose extraction](../../internal/attestation/compose.go), both verification callers, [result collection](../../internal/attestation/instances.go), report evaluators and [NEAR verification](../providers/near/near_attestation.md) together.

   Bind the original bytes. Use a bounded structural parser for supported `services.*.image` entries with the pinned YAML library. Return unknown fields to the caller. Reject malformed or ambiguous input, unsupported resolution and overflow. Never scan raw text after a parse error. Preserve each tier, repository and digest relation even when lookups share bytes.

   Keep tag-only services visible. They cannot satisfy a digest requirement. Verify literal pinned defaults, including `COMPOSE_MANAGER_IMAGE` and `OTELCOL_MANAGEMENT_IMAGE`, without reading the environment or running scripts. Record the runtime override gap and keep separate action-file checks. Compare all required components with their results. A missing lookup cannot disappear from an enforced signer check because `sigstore_verification` is allowed to fail.

   In the compose-manager and image provenance reports, distinguish the services a verifier can enumerate from the images and runtime values it can authenticate. Scope Venice findings to deployments that use the sampled launcher.

   Fuzz the parser. Test duplicate services, comments, variable defaults and overrides, 65 digests, shared digests across repositories and tiers, and a missing final result. Count required and diagnostic requests separately. Replay NEAR and Venice with the required registry and signed index exchanges. Preserve the [historical launcher lookup failure](../../internal/integration/testdata/current/venice_dstack/report.txt) as a refusal case where required signer evidence is absent.
4. **1a — Route classification and Venice dstack evidence.**

   **Point of discussion.** Decide how both `serve` and `verify` establish the expected evidence before selecting a verifier or applying format-specific policy. Reconcile the authority, exact model, aliases, `upstream_model` and supported protocol with the provider contract and redacted samples. Both formats can use `v1`. A protocol name alone cannot distinguish them.

   Compare a reviewed local mapping with an authenticated source for the same requirements. Do not assume a static model list is necessary. Require a trusted expectation independent of the returned attestation, a model suffix or catalog claim. Document how to handle new models and migrations. Refuse ambiguous, unknown and conflicting routes. Test that substituting a valid report of the other format cannot remove a mandatory check.

   Resolve the expected protocol and evidence requirements once for the configured authority and exact model before any verification or cache reuse. Carry that decision unchanged through both callers. Bring any necessary route setup forward from 4b without changing authorization reuse. Check both E2EE and explicit TLS-only operation. On the `v1` E2EE path require the outer `ecdsa` algorithm and the bound secp256k1 key. Verify request selection in the attester, proxy and standalone probe with controlled TLS tests. If the GET query changes, capture new exchanges for exact [replay matching](../../internal/capture/capture.go).

   Reject mixed formats, duplicate markers, null or empty `api_version` and unsupported versions before applying `allow_fail`. A non-null `gateway_attestation` already selects an unsupported [format](../../internal/formatdetect/detect.go) for Venice. Reject `gateway_attestation`, `model_attestations` or `all_attestations` by presence on either Venice `v1` variant, including null, empty and partial batches. Test a batch with an otherwise valid top-level quote and key. Preserve the matching ACI quote echo in 1q. Require zero authorization publication and zero probe or proxy chat sends on rejection.

   **1a.1 — Resolve and check the route.** Freeze the reviewed mapping at startup for the lifetime of the server. Require one expected protocol and format per provider, normalized authority and exact model. Validate aliases and expected upstream IDs before use. Reject conflicting configuration at startup. Treat an unlisted alias such as the observed Qwen 3.5 ID as unknown until reviewed, even with a matching echo. Never share authorization on the strength of a common upstream string.

   Check policy before [report cache access](../../internal/proxy/proxy.go), shared verification (now unified into [`authorizationStore`](../../internal/proxy/authorization.go)), Explore, standalone verification and the [Phase 4 store](../../internal/provider/route.go). The existing keys omit policy revisions. Keep the authority and mapping fixed across requests. Require a restart with fresh caches for a change. Test a same-model format change with two server instances. Warm the first cache, then repeat with verification still in progress on the first instance. The second must verify independently in both cases. A late result from the first cannot publish or evict on the second. Test alias conflicts and unknown routes with zero sends.

   Reassess the ACI gateway report's format selection risk. Document the source of alias and route authority and what remains outside the quote. Apply the [Venice assessment criteria](#attestation-gaps-in-each-phase) to any remaining provider limitation.

   Use three independently tested commits for 1a. Test the route checks against both shapes in 1a.1. Connect dispatch only when all required verifiers for a route are ready. No intermediate commit may authorize a route with a pending required check.

   **1a.2 — Check auxiliary OHTTP data.** Reject malformed, contradictory and ambiguous evidence. Cover `ohttp_attestation` and nullable `ohttp_key_config`. Check the nested algorithm, encodings, Ed25519 signature over the decoded configuration and agreement of both copies when present. This checks consistency only. Reject a changed signature or conflicting copy even when `response_schema` is allowed to fail.

   In the guide distinguish auxiliary signature consistency from attested key custody. Test missing and null fields separately. Historical Venice responses show [neither field](https://github.com/13rac1/teep/blob/f5e5d67c765253c41031dc8012f903fe89fa9a0b/internal/integration/testdata/venice_e2ee-qwen3-5-122b-a10b_20260405_221756/responses/0001_api.venice.ai_api_v1_tee_attestation.body) and [only a flat field](https://github.com/13rac1/teep/blob/b299afbcdb2e7f4d3a332facdec24d48b5f965fd/internal/integration/testdata/venice_e2ee-qwen3-5-122b-a10b_20260424_015841/responses/0001_api.venice.ai_api_v1_tee_attestation.body). Use retired shapes as negative cases. Label constructed null cases separately. Never expose an OHTTP endpoint or accept an auxiliary key as a chat key. If a route requires OHTTP or its applicability is unclear, refuse that route. Record any missing verifier for a served route in an issue. Require full verification before adding support.

   **1a.3 — Verify the manager evidence when enabling dstack.** Fix [Venice parsing](../../internal/provider/venice/venice.go) and compose-manager verification together so recognized evidence cannot disappear between parsing and verification. Use `jsonstrict.Unmarshal` and [nearparse](../../internal/provider/nearparse/auxiliary.go) types.

   Check `gpu_evidence_omitted` against the supplied GPU evidence. Return unknown paths to the caller, preserve action limits and propagate `ComposeManagerAttestation.Bytes()` into `RawAttestation`. Treat `quote`, `vm_config`, `signing_key` and `request_nonce` as optional duplicates only after checking their wire names and consistency. Require `intel_quote`, nested VM configuration, `signing_public_key` and the client nonce.

   Use one applicability rule in [VerifyComposeManager](../../internal/attestation/compose_manager.go) and [composeManagerPending](../../internal/attestation/report.go). Keep `FormatNear` mandatory. Apply the Venice dstack requirement through trusted route policy from registry construction. Other providers also use `FormatDstack`. Do not branch on provider names or require the launcher on every dstack deployment. Present evidence or an authenticated compose that runs `nearaidev/compose-manager-launcher` also requires verification.

   Test removal of both the manager evidence and the launcher indication with `compose_binding` allowed to fail. The route must still require the manager quote, TCB and actions. Keep the Venice defaults and add no actions waiver.

   Pass the binding result from both `internal/proxy/proxy.go` and `internal/verify/verify.go`. Never use unauthenticated compose to exclude required checks. Test missing evidence, quote and measurement mismatch, nonce and action binding, unavailable sources and valid deployments.

   Compare with [NEAR compose-manager](../attestation_gaps/near_compose_manager.md) and `nearai/compose-manager` revision `c6684d61b1f133ad19c8bfe694a65cdf62ed8f7c`. Document the limits of retained actions and the two Qwen local builds. Check which shared identity and weight claims apply to these deployments.

   Require zero probe and proxy chat POSTs for missing or invalid required compose-manager evidence. In 1a update direct report construction in [venice_test.go](../../internal/integration/venice_test.go) and concurrent replay. Capture all required compose source exchanges for a positive replay under normal policy. Test missing source replies as a refusal. The old dstack fixture lacks these exchanges. Do not borrow the NEAR actions waiver.
5. **1q — Fix contradictory ACI quotes.** [`aciToRaw`](../../internal/provider/aci/aci.go) warns and continues when the top-level `intel_quote` differs from `attestation.evidence.quote`. Reject conflicting echoes before verification even when `response_schema` is allowed to fail. Test matching echoes, conflicting echoes and the canonical report without a top-level echo.
6. **1b — ACI compatibility schema.** Update [ACI parsing](../../internal/provider/aci/aci.go) and `image_provenance_test.go`. Recognize optional `gpu_evidence_omitted`, `service_capabilities.tee_only` and `attestation.source_provenance.build_output_sha256`.

   Preserve canonical required fields, reject invalid types and conflicting GPU evidence, and test both formats. Never accept a build claim as proof of provenance. Update the ACI gateway assessment for the quote and schema checks in 1q and 1b. Record what the GPU fields establish and check the scope of the hardware binding report.
7. **1c — Measurements.** Identify the deployed GPU image and reproduce RTMR1 and RTMR2 from official non-development assets per [measurement policy](../measurement_allowlists.md). Use the release-specific tool, such as `mk-image-mr` for dstack-nvidia-0.5.12 or `dstack-mr measure` for 0.5.15. Record the release, tool revision, asset digest and deployment parameters. Keep gateway images separate.

   Update `venice.DefaultMeasurementPolicy` only for reproduced values. Test a mismatch. Leave hardware-specific RTMR0 policy unchanged. Reconcile the dstack integrity report with the independent release checks and any remaining reliance on provider discovery.
8. **1v — Fix live validation.** Complete these three commits before running the live suite. Update [testing instructions](../transport/testing.md) with each change.

   **1v.1 — Remove inference content from test output.** At the plan baseline, the [shared helpers](../../internal/proxy/integration_common_helpers_test.go) and [Venice tests](../../internal/proxy/integration_venice_test.go) printed response text, snippets, tool values and error bodies. Apply the [metadata allowlist](../sensitive_data.md#allowed-protocol-metadata) to logs, assertion failures and skip messages. With synthetic replies, assert that verbose output contains none of the supplied content or credentials on success, refusal and malformed responses.

   **1v.2 — Preserve live failures.** Replace the retry loop in `E2EEPlaintextToolCalls` with one attempt. Fail on transport, HTTP, body read and decoding errors. Check the chat status and completion before accepting the report in `AttestationReport`. Test these failures with controlled responses and assert no second request. Only a valid completed reply without tool calls can leave tool coverage unavailable. Record that result separately from a pass.

   **1v.3 — Select routes and check their factors.** Update the Venice suite and [report targets](../../Makefile) together. Replace the unapproved Qwen example in [setup](../../README.md), [CLI help](../../cmd/teep/help.go) and [API support](../api_support.md) with a reviewed route. At the plan baseline, the live helpers set `Offline: true` except where the report subtest overrode it. The Venice helpers now use online verification. Use production enforcement for every positive test. Retain explicit TLS-only controls separately.

   Use a reviewed dstack model and a reviewed ACI compatibility model. Use the two Phase 1 command models above as candidates. Confirm their current deployments before each run. Replace the old fixed targets and the default Qwen3.6 success case. Make the model selection explicit in both report targets and the integration suite. After this change, run the following commands in the isolated environment with live authorization.

   ```sh
   VENICE_E2EE_MODEL=e2ee-glm-5-3-flash make integration-venice
   VENICE_E2EE_MODEL=e2ee-qwen-2-5-7b-p make integration-venice
   make report-venice report-venice-aci
   ```

   Check the expected format independently of the returned fields. For dstack require the model quote, model REPORTDATA and manager checks. For ACI require the gateway quote, gateway REPORTDATA and key custody. Assert the visible allowed failures for the absent model quote and binding. Require actual encrypted response confirmation for the E2EE cases in both client modes. Keep the captured Qwen3.6 and Qwen3.8 local builds as refusal tests with zero chat transmissions. Test the unapproved alias and unavailable GLM ID separately. A changed deployment requires review before replacing a test input.
9. **1d — Replay and provider guide.** Include minimal redacted fixtures and owning documentation with each preceding fix. Complete coverage in [integration tests](../../internal/integration/venice_aci_test.go).

   Keep historical `venice_aci_2` as evidence of missing GPU data. Expect a failed payload check and allowed skips for the signature and nonce checks. Test invalid GPU evidence separately. Add fresh GPU-present samples and compare gateway identity only within a common key epoch. Preserve signed bytes while removing secrets, account identifiers and inference content.

   Compare each new factor outcome with 1g. Explain changed results by route and evidence, including any remaining allowed failures. Update the ACI deployment assessment and check whether the hardware binding analysis changes. Check the Venice guide and its [provider index](../providers/README.md) entry against the new fixtures. Record in the checkpoint which shared reports cover Venice and whether the evidence warranted a separate assessment. Revisit that decision when the evidence changes.

**Acceptance.** Run the handoff checks, both live commands when authorized and the replay tests. Require no unknown or missing schema fields for current positive samples. Confirm that required evidence cannot become optional through format selection and that an enforced failure prevents inference.

## Phase 2 — Shared verification and ACI E2EE

Start with 2c because gateway TDX checks do not depend on Rekor or a new suite. Complete the independent receipt and admission work before waiting for external evidence. Steps 2e and 2b have separate prerequisites. Review each independently as its evidence becomes available. Neither blocks the other or the independent Phase 3 work. Review the completed changes at the intermediate boundary. Track unavailable proofs separately. Do not delay unrelated implementation for upstream audits or an unpublished derivation proof. Split work into separate pull requests when an open design decision would delay unrelated fixes.

Use separate commits for each approved item. Keep the Venice cooldown change with the two cache paths in Phase 4. Update the affected [gap reports](#attestation-gaps-in-each-phase) and owning guide with each change. In the ACI gateway assessment, reconcile gateway collateral in 2c, receipt coverage in 2r and the checks before dispatch and on each response in 2d.

For 2r and 2e, compare the pinned protocol revision with the revision in the ACI specification audit before changing any protocol claim. Keep the audit's scope explicit.

Reconcile affected factor tables and counts against the code for [#317](https://github.com/13rac1/teep/issues/317) without taking on unrelated documentation.

1. **2c — Gateway TDX, [#310](https://github.com/13rac1/teep/issues/310).** At the plan baseline, `evalGatewayTCBCurrent` and `evalGatewayTCBNotRevoked` returned `NotApplicable` for TDX. Evaluate the gateway's own authenticated Intel PCS collateral, TCB status and PCK revocation independently of model results.

   Follow existing TDX policy for status classification and explicit offline skips. Cover current, outdated and revoked states, absent or invalid collateral, upstream errors and SEV-SNP regression cases. Test blocking under enforcement and accurate reporting under explicit allowed policy.

   Defer separate SEV-SNP revocation work ([#297](https://github.com/13rac1/teep/issues/297)).
2. **2a — Gateway images, [#275](https://github.com/13rac1/teep/issues/275).** At the baseline, [checkComponentRepoPolicy](../../internal/attestation/report.go) returned early without model repositories. Verify authenticated gateway compose images independently against [gateway policy](../../internal/provider/aci/policy.go).

   Use the complete service list from 1s. Test missing, unlisted and mixed images with and without model repositories, plus dstack without gateway evidence. Report the gateway result independently even when the model factor fails for absent model evidence. Preserve existing enforcement.

   Replay both Phala Cloud captures cited in 2e against the baseline policy. Each lists seven pinned services. `grafana/alloy` and `ghcr.io/phala-network/cvm-log-collector` are absent from the five [gateway entries](../../internal/provider/aci/policy.go). Require visible findings for both before updating policy.

   The Venice gateway (superseded scratch capture omitted; see `internal/integration/testdata/`) also contains both unlisted images. All five sampled gateway compose strings match the same stable release digest. Only one sample has a teep report that verifies the gateway binding. Neither a repository name nor the release of a compose file proves the signer of each image. Keep both findings pending separate review.

   **2a.1 — Image provenance.** Compare repository names, digests, release manifests and signer evidence. Defer audits of image code and runtime behavior to a separate effort. Neither the audit nor its results are prerequisites for protocol implementation. Preserve unlisted image findings and current enforcement. Never infer signer approval from the presence of a service in a compose file.

   Collect fresh attestation-only captures when authorized. Check affected Venice, Phala Cloud and NanoGPT deployments before expanding their shared list. Restrict a deployment-specific approval to its verified scope. Keep factor promotions in separate pull requests.

   Update `GatewayImages` only for justified entries. In the ACI gateway assessment, distinguish compose binding, repository recognition and signer verification for each affected deployment. Record the limits of `ComposeBindingOnly` and any unconfirmed images. Retain a negative control for an unapproved image and replay before and after the change. Observing an image in a capture does not authorize it. Leave unconfirmed entries unlisted.
3. **2l — Fix receipt diagnostics before extending receipt use.** At the plan baseline, the [proxy](../../internal/proxy/receipt.go) and [standalone check](../../internal/verify/receipt.go) logged receipt IDs. The [fetcher](../../internal/provider/aci/receipt_fetch.go) included IDs in errors. Keep IDs for protocol lookup and comparison only. Apply the [metadata allowlist](../sensitive_data.md#allowed-protocol-metadata) to explicit fields, wrapped errors, report details and [HTTP diagnostics](../../internal/tlsct/transport.go), including paths and URL errors. Preserve typed failure categories, status, cancellation and generation-specific invalidation.

   Use distinct synthetic IDs in headers and receipts. Assert neither appears in logs or returned diagnostics on success, unknown fields, mismatch, malformed evidence, 404, timeout, cancellation and interrupted streams. Check debug logging and both callers. Update the [transport guide](../transport/README.md).
4. **2r — Fix shared receipt verification before using probes.** The [proxy](../../internal/proxy/receipt.go) and [standalone verifier](../../internal/verify/receipt.go) call `aci.VerifyReceipt`. Apply the forwarding and serving-attempt requirements for canonical service here for successful aggregator responses. Test both modes with Phala Cloud evidence and update its guide. Keep the documented v2 request-hash limitation separate. Repeat these checks with v2.1 in 2e and with Venice's model mapping before canonical Venice deployment.

   Require the signed forwarding event independently of any rewrite policy. Reproduce only specified transformations using independently known inputs. A known mismatch must fail. If teep lacks the inputs or deterministic serialization rules, report a distinct failed factor for the transformation. Limit any `allow_fail` exception to that factor and the affected deployments. Never waive missing or malformed forwarding evidence, signature, response binding, session or model checks. Exercise an enforced refusal and an allowed finding on the same unreproducible transformation.
5. **2d — Request outcomes, [#278](https://github.com/13rac1/teep/issues/278).** In `serve`, use the actual authorized request for each applicable exchange check, including enforced checks. Do not send synthetic chats. Keep the result deferred until evidence is available. An unevaluated check cannot count as a pass. Standalone `verify` retains its explicit diagnostic.

   Before sending, enforce every applicable admission requirement, including route and key authentication, protocol support, keyset validity, session pins and transport trust. A failed enforced prerequisite prevents transmission. No exchange result can waive authentication or authorize plaintext.

   Evaluate `e2ee_usable` when processing the encrypted reply. A reply without a required decrypted field cannot confirm usability. Check `aci_receipt_verified` on each applicable successful response, including pinned TLS-only service. Evaluate `aci_request_transformation_verified` separately. Record a failed check when its evidence fails. Distinguish cancellation and incomplete observations from provider failures. Never release unauthenticated ciphertext or plaintext on a decryption error. Preserve mandatory receipt checks, buffered response withholding, stream termination and the [existing drain rules](../transport/README.md).

   Report each failure with its enforcement status. Show allowed failures in the [dashboard](../../internal/proxy/dashboard.go) and log a warning or stronger using only [permitted metadata](../sensitive_data.md). Keep request statistics separate from the existing model and generation summary in cached attestation. Preserve [cancellation and invalidation rules](../transport/README.md). A prior success cannot hide a later failure. Never treat a receipt for one request as proof for another.

   The [registry](../../internal/provider/registry/registry.go) sets the chat paths and the model exclusions. Check the [default lists](../../internal/attestation/report.go) against the effective [configuration](../../internal/config/config.go) before applying a decision.

   | Route | Chat path | Default treatment of `e2ee_usable` | Receipt requirement |
   | --- | --- | --- | --- |
   | Venice v1, both formats | `/api/v1/chat/completions` | Allowed | No canonical receipt |
   | NanoGPT | `/v1/chat/completions` | Allowed | No canonical receipt |
   | Phala Cloud canonical, including pinned TLS only | `/v1/chat/completions` | Allowed | Verify each actual successful response, including TLS-only requests. |
   | NearDirect, NearCloud, Chutes and Tinfoil Cloud | `/v1/chat/completions` | Enforced when applicable | No canonical receipt |

   The registry disables Tinfoil Direct before route selection. The table does not establish that a model supports chat. Exclude unsupported endpoints. Metadata requests, including Explore attestation and report reads, must never send inference. Test zero sends for unauthorized requests and invalid prerequisites. A valid request after a metadata cache hit must use its own response for verification.

   Keep the [canonical suite check](../../internal/provider/aci/canonical.go) before encrypted sends in both modes. Test zero sends for unsupported suites. Use both Phala Cloud fixtures for v2.1 selection and authenticated v2-only evidence for v2. Historical v2 outcomes cannot demonstrate v2.1.

   [Shared router evidence](../../internal/provider/route.go) can span models. Scope outcomes to the request, model and authorization generation. Preserve failures in request statistics after eviction. Only the generation in use can be invalidated by its request. Test two models, concurrent success and failure, replacement during a request, cancellation, late stream failures, and allowed and enforced findings in both response modes. Document what clients can receive before final verification.

6. **2e — ACI v2.1.** Use `Dstack-TEE/private-ai-gateway` revision `2b840d6ce5b4a842fa5a0cb8b96daf517c7662b6`, `spec/e2ee-v2.md` §10 and `spec/e2ee-v2-test-vectors.md`. Update `internal/provider/aci` key selection, `internal/e2ee`, proxy and verify together.

   Require v2.1 when the authenticated canonical keyset lists its X25519 suite, even when a v2 key shares its ID. Reject a missing authenticated key when policy requires v2.1. Ignore unsigned version claims for selection.

   Separate the secp256k1 key used in existing custody checks from the X25519 encryption key. Preserve KMS root and app ID verification. In `src/dstack.rs` the gateway receives a KMS signature over the purpose and a secp256k1 counterpart for the X25519 role.

   The Venice compatibility keyset (superseded scratch capture omitted; see `internal/integration/testdata/`) repeats the X25519 key bytes in the custody entry. The recorded probe used the Venice ECDSA path. Equality of these fields cannot prove the KMS relationship.

   **Required bindings.** Verify the fresh canonical statement over the entire keyset. Select the exact X25519 suite, key ID and public key from that keyset and bind them to the same model, route, lifetime and generation. Preserve the enforced `aci_key_custody` check for the existing secp256k1 key. Independently verify the X25519 role record, the matching advertised public key and the KMS signature chain for `aci.e2ee.x25519.v1` over its secp256k1 counterpart against the accepted root and authenticated application. Reject missing, duplicate, malformed or inconsistent evidence. Compatibility REPORTDATA cannot authorize this selection.

   **Separate derivation check.** The counterpart signature does not establish that the X25519 key derives from the same KMS secret. Report this as a distinct failed factor. Scope any default `allow_fail` to this unavailable relationship on the affected canonical deployments. Test strict refusal with the exception removed. Reject contradictory evidence independently. Never report a custody pass from matching public fields, source inspection or successful decryption. Explain the residual private key exposure in the [KMS assessment](../attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody) and route scope in the [gateway assessment](../attestation_gaps/aci_gateway.md#aci-encryption-suites).

   Both [standard](../../internal/integration/testdata/current/phalacloud_aci/responses/0001_tee.redpill.ai_v1_aci_attestation.body) and [rapid](../../internal/integration/testdata/current/phalacloud_aci_rapid/responses/0001_rapid.inference.phala.com_v1_aci_attestation.body) keysets list v2.1. Their recorded probes used v2. Implement and test with pinned vectors and controlled TLS exchanges while live evidence is unavailable. Require a positive v2.1 exchange for deployment confirmation. Never select v2 on a keyset that requires v2.1.

   Bind the reply key and request body as specified, verify the response and clear ephemeral secrets on every exit. Update [API support](../api_support.md) and [Phala Cloud support](../providers/phalacloud/phalacloud_support.md).

   Ship v2.1 with header selection and `ReceiptRequestHash` in [inference preparation](../../internal/provider/inference.go) and receipt verification in the proxy and [standalone probe](../../internal/verify/tls_inference.go). These paths use `*e2ee.ACIv2Session`. Check the same type assertions in `internal/e2ee/relay.go` and `internal/e2ee/sse.go`. Keep a common session type if it can enforce both suites without ambiguity.

   Carry the authenticated suite and key through authorization, `InferenceInput` and `encryptInference` in the same change. Exercise both suites through canonical Phala Cloud request preparation, using authenticated v2-only evidence for the v2 case. Use real protocol exchanges for the v2.1 checks. Recorded `CapturedE2EE` outcomes cannot establish these results.

   Check every response MAC before releasing that object. Cover invalid SSE lines and changed event order with the pinned vectors and a receipt over the raw stream. Check version-specific headers, session pinning, keyset digest and receipt verification in serve and verify. Preserve the documented Phala Cloud v2 receipt limitations. For v2.1 require a reproducible restored request hash before sending. A generic stream check or a receipt without the request comparison cannot satisfy the v2.1 test.

   Test both suites with request `messages[].reasoning`, `messages[].reasoning_content` and tool-call arguments. Under v2.1 encrypt each defined string at its specified path (§10.5). Preserve the v2 refusal of these free-text inputs before transmission. Assert no clear values on the wire. Cover response refusal text, tool arguments and log probabilities under v2.1. Distinguish [upstream SSE](../../internal/provider/aci/e2ee.go) reassembled for a non-streaming client from an upstream JSON response. Use separate vectors for buffered response verification and claim live buffered support only with an actual buffered exchange.
7. **2b — Rekor verification.** Implement the following fixes as separate commits. Share the results with [supply-chain caching](supply_chain_caching.md) without adding persistent storage. Update [NEAR verification](../providers/near/near_attestation.md), [image provenance gaps](../attestation_gaps/near_image_provenance.md), [model weight claims](../attestation_gaps/model_weights.md), README_ADVANCED and the affected provider guides. Exercise the same checks in serve, verify and replay.

   The signed samples (superseded scratch capture omitted; see `internal/integration/testdata/`) include exact DSSE entries for four fresh lookups and historical dstack 0018. Use the other manager and launcher bundles to test selection among multiple candidates. Require the selected entry to match throughout. Never combine the SET or proof of one entry with the envelope of another.

   For each of the nine bundles, compare the decoded payload hash and signature with the DSSE record in its own transparency log entry. Both match in all nine. Hashing the exact `dsseEnvelope` JSON object bytes in the retained bundle reproduces `spec.envelopeHash` only for the two gateway release statements and the private AI launcher. The other six remain incomplete for 2b.2 even where the canonical log entry matches.

   Capture the original envelope bytes from the signing or publication path before any JSON reserialization. Preserve the payload type, signature and certificate with the corresponding entry. Require both recorded hashes to match. Include a test where the payload and signature match but the envelope hash differs.

   In the provenance assessment, distinguish missing capture bytes from evidence the publisher omits. State which signed subject and platform a verifier can establish. Check the separate claim about loaded weights even when image verification succeeds.

   The log snapshot (superseded scratch capture omitted; see `internal/integration/testdata/`) lists prior trees whose sizes sum to the observed index offsets of 121,904,262 and 4,347,064,786. These sums explain the samples but cannot establish an authenticated ordering. Require trusted metadata for that relationship.

   The pinned [Sigstore entry verifier](https://github.com/sigstore/sigstore-go/blob/v1.2.1/pkg/tlog/entry.go#L468-L517) offers two paths. `VerifyCheckpointAndInclusion` delegates to Rekor Tiles. Its [note parser](https://github.com/sigstore/rekor-tiles/blob/5d098a2b6443/pkg/note/note.go#L194-L196) excludes spaces in the full v1 origin. Its [proof check](https://github.com/sigstore/rekor-tiles/blob/5d098a2b6443/pkg/verify/verify.go#L32-L36) uses the outer index. `VerifyInclusion` uses the proof index, but the [v1 signature check](https://github.com/sigstore/rekor/blob/v1.5.2/pkg/verify/verify.go#L116-L138) does not establish the expected origin or match the signed size to the proof. Neither path establishes the shard order. [Leaf verification](https://github.com/sigstore/sigstore-go/blob/v1.2.1/pkg/verify/certificate.go#L25-L34) needs a trusted observer time and Fulcio authorities. The [DSSE record](https://github.com/sigstore/rekor/blob/v1.5.2/pkg/types/dsse/v0.0.1/entry.go#L342-L350) hashes the submitted envelope bytes. Keep the six incomplete entries unresolved.

   **Evidence required for acceptance.** Implement and test each independent verifier with complete evidence. Leave incomplete cases unresolved. Obtain signed checkpoints, trusted log and shard metadata, historical signing keys and Fulcio chains with validity periods. Collect the signed artifacts and full envelopes for each supported entry type, including the parent index where applicable. Evaluate `tlog.VerifyCheckpointAndInclusion` and `verify.VerifyLeafCertificate` in the pinned `sigstore-go` v1.2.1 and the [Tinfoil trust source](../../internal/provider/tinfoil/sigstore.go) for reusable verification and authenticated root loading. Keep live root retrieval under `tlsct` and replay independent of the network. Do not trust roots supplied by the entry.

   [Venice entry 0017](../../internal/integration/testdata/current/venice_dstack/responses/0017_rekor.sigstore.dev_api_v1_log_entries_retrieve.body) contains DSSE hashes and signatures without the full envelope. Its signed entry timestamp (SET) and proof have different indexes. Preserve both index values when constructing the log entry. In the pinned library, the deprecated `tlog.NewEntry` copies the outer index into the proof. Test the distinct indexes through `tlog.ParseTransparencyLogEntry` before choosing the integration. Confirm the log's shard mapping and the source for complete signed subjects. Block dependent work if the required evidence cannot be obtained. Do not relax checks to retain a passing fixture.

   **Signed shard policy.** [PR #190](https://github.com/13rac1/teep/pull/190)
   proposes a signed file with named sections.
   Add a required public Rekor v1 section when the updater and the approval
   process exist. Include the section in the first supported format or
   require a format change that older readers reject. An optional section
   that older readers can ignore cannot enforce a restriction. Resolve the [shard order gap](../attestation_gaps/near_image_provenance.md#rekor-v1-shard-order)
   by identifying who can attest to the order and final sizes and which
   evidence the publisher must review. Keep the Rekor v2 verification of
   the update independent of the v1 map it supplies.

   - After verifying the signed file and its version, decode each log key
     ID and its complete ordered tree list from index zero. Require a
     positive final size for each closed tree. Only the last tree may
     omit its size. Refuse nulls, duplicate logs and malformed sections.
     Validate the shard map (`NewRekorV1ShardMap`, removed as unused dead code
     until PR #190 lands) before publishing an update. A missing required
     section rejects the update. An explicitly empty list authorizes no trees.
   - Use the same accepted policy version for an entire verification.
     Preserve index presence before converting wire fields to integers.
     After authenticating the SET and checkpoint, call `CheckPosition`
     with the authenticated key ID, exact origin, signed tree size and
     both indexes. Require the same tree size and root in the inclusion
     proof. Refuse an unknown log or tree. Never substitute the observed
     order from the log API. Record the policy version and digest for
     offline replay and invalidate dependent authorizations on withdrawal.
   - Re-add shard-map bundle tests when the signed updater exists to test
     signed updates, rollback, withdrawal and missing policy through both
     clients. Keep #167 open until checkpoint authentication and enforced
     position checks both run in production.

   **2b.1 — Fix checkpoint authentication, [#167](https://github.com/13rac1/teep/issues/167).** [`verifyInclusionProof`](../../internal/attestation/rekor.go) uses the supplied root. Verify the checkpoint signature under the trusted key for that log and origin. Match its tree size and root to the proof and verify inclusion of the SET-authenticated entry in that tree. Check the index relationship under the authenticated shard rules. Keep SET and inclusion results distinct. Test a valid sharded entry, wrong log or key, missing or malformed checkpoint, inconsistent position, size or root and an invalid SET.

   **2b.2 — Fix signer authentication, [#164](https://github.com/13rac1/teep/issues/164).** `parseFulcioProvenance` reads identity claims from a parsed certificate. Verify the signing chain against trusted Fulcio roots at the authenticated signing time, including applicable certificate transparency and usage checks. Verify the artifact signature and bind its signed subject to the requested digest before accepting signer identity. For DSSE, verify the complete envelope against its recorded hashes and signature. `NoDSSE` cannot establish this binding. Keep explicitly pinned raw keys distinct from certificate identities.

   Test valid historical certificates, untrusted or expired chains at signing time, incorrect identities, absent envelopes, mismatched subjects and failed retrieval. For a signed OCI index verify the signed index digest, registry content and platform membership before [attributing a result to a child](../../internal/attestation/instances.go).

   **2b.3 — Fix entry selection, [#277](https://github.com/13rac1/teep/issues/277).** Trace entry selection through `classifyRekorEntry` and both signer factors. Require a fully verified signer authorized for that repository and tier. A provider-wide signer match cannot supply a missing component policy. Use the signed index path only after a successful empty direct search. Never turn a failed search or invalid direct evidence into index success.

   A GitHub OIDC issuer alone cannot establish signer identity. Test reordered entries, unlisted repositories, wrong signers, failed lookups and signed parent indexes with valid and invalid platform membership. Preserve the signed index lookup bounds and refusal rules.
   Reuse [PR #261](https://github.com/13rac1/teep/pull/261) for [index discovery](../../internal/attestation/image_index.go), digest verification, platform membership and [shared lookups](../../internal/attestation/instances.go). Both [serve](../../internal/proxy/proxy.go) and [verify](../../internal/verify/attest.go) already use it. Keep the signed subject digest distinct from the pinned child digest. Apply one authenticated selection rule to direct and parent records. Reorder candidates in tests. Require the same outcome with an unrelated signer before or after the authorized one, and a failure if none is authorized.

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

   The public comparisons (superseded scratch capture omitted; see `internal/integration/testdata/`) resolved `refs/heads/main` to `9ebe13874cc1a7a5ecce568919134e71fa2e6b79`. The sampled gateway commit was 61 commits behind. The [release workflow](https://github.com/Dstack-TEE/private-ai-gateway/blob/a4b52d3838054dd913fc31648904c03d979491e0/.github/workflows/gateway-release.yml#L18-L20) also accepts release tags. Confirm trusted ancestry separately.

   The 117-commit comparison used 1,858,788 bytes without pagination. Page one with `per_page=1` still used 1,258,754 bytes and listed 289 files. Page two used 15,841 bytes and omitted the files. Pagination alone cannot guarantee the current 1 MiB bound. Repeat short, long and divergent comparisons through the production client and verify completeness and credential requirements. Select a bounded proof supported by the API. Reject incomplete, malformed, divergent and oversized results.

   Test long histories and missing ancestors. Existence alone proves neither relation.
4. **3d — [#287](https://github.com/13rac1/teep/issues/287).** Add `internal/integration` coverage under `-race` using TLS test servers. Exercise configured templates through verification, shared first requests, cancellation of one waiter, owner shutdown, unrelated callers, confirmation and refusal expiry, ordinary 403 responses, actual rate limits and recovery.

   Count requests. Prove a refused or interrupted check cannot publish an authorization and cached confirmation cannot authorize another scope. Update [transport tests](../transport/testing.md).

**Point of discussion — [#312](https://github.com/13rac1/teep/issues/312).** Distinct commits can exhaust the shared GitHub quota despite coalescing. Assess observed demand, existing confirmation and refusal caches, rate-limit headers and the impact on other users of the same address. Defer any new cap until justified.

If adopted, account for actual outbound requests inside the shared operation and test independent progress and recovery. Never treat quota exhaustion as successful verification.

### Intermediate integration boundary

Review Phases 1–3 from `94b0f5e4` with all unsquashed fixes, source callers, prior findings and owning documents. Review the implemented parts of 2b and 2e. Track incomplete Rekor checks in #164, #167 and #277 and unavailable deployment evidence in 2e and 5. Allow independent Phase 4 work after review while unsupported routes remain refused. Do not cache a stronger result than fresh verification provides. Require `make check`, the focused replay and race tests and authorized `make integration` coverage. Resolve material findings before proceeding.

At **both integration boundaries**, require an independent [technical review](../workflows/review.md#documentation-and-plan-review) of the affected guides and [gap reports](#attestation-gaps-in-each-phase). Trace each changed teep claim to the file and function and each deployment or protocol claim to a dated capture or pinned revision. Check the attacker, gain, control and residual risk for each impact. Reconcile factor outcomes with reports, defaults and explicit overrides. Check that blocked work and missing coverage remain visible. Record the reviewed documents, evidence and remaining limits in the boundary checkpoint. Resolve unsupported claims and missing findings before proceeding.

Apply the [boundary workflow](../workflows/review.md) at both boundaries. Squash only local unpublished fixups after review converges, check empty `git diff <pre-squash-HEAD> HEAD`, rerun invalidated checks and independently review the resulting commits if squashed. Record final SHAs and evidence in the checkpoints.

### Shared NEAR v4 investigation

**Relay authorization.** Keep a fixed [route mapping](../providers/venice/venice_support.md#sealed-chat-through-near) per server. Distinguish
the protocol, signing suite and key mode before lookup. Bind the selected
key to its verified replica set and lifetime. Do not reuse a v1
authorization for a sealed request. Scope failures to the provider,
route, protocol and key generation. Apply the [transport rules](../transport/README.md)
to connection reuse. Never share credentials across providers.

**First deployment.** [Native NEAR Cloud](../api_support.md#nearcloud-sealed-chat) selects Ed25519 sealed chat explicitly per
model. Qwen3 VL passed the live comparison. Keep NEAR v3 and
Venice v1 as defaults. Refuse unsupported selections and never retry
with a different protocol. Share the envelope and response checks.
Keep gateway measurements and TLS identity checks specific to each
route. Verify every report, including reports from proxies on the same VM.
Keep the common model key and instance event checks. The local builds (superseded scratch capture omitted; see `internal/integration/testdata/`)
fail `compose_manager_actions`. Only Venice sealed routes add this
exception to the Venice defaults. Native TLS checks and v1 defaults stay
in force.

On 26 December 2026, standalone verification passed sealed text chat
on these Venice IDs. All four reported `compose_manager_actions` as
an allowed failure.

- `e2ee-qwen3-6-35b-a3b`
- `e2ee-qwen3-8-27b`
- `e2ee-deepseek-v4-1-flash-1017`
- `e2ee-deepseek-v4-1-flash-1017-abliterated`

The initial GLM Flash probe stopped on a repeated instance ID before inference.
The proxy completed buffered and streaming text chat on
`e2ee-qwen3-8-27b`. Two streaming tests with a 64-token limit
returned incomplete replies. Both modes met the same completion checks
with 256 tokens. These 26 December observations remain independently
unverified pending a redacted capture at the final integration checkpoint.
The [public fixture](../../internal/provider/venice/testdata/near-v4.json.gz)
covers attestation only. The [metadata decoder](../../internal/provider/venice/relay_metadata.go)
rejects null values at every depth in Venice verification claims.
The separate tool comparison (superseded scratch capture omitted; see `internal/integration/testdata/`)
observed calls through the four routes. Neither comparison demonstrates
a signed receipt or support across the fleet.

| Behavior | Reference implementation | Route evidence |
| --- | --- | --- |
| Shared test data | The [SDK vectors](https://github.com/nearai/inference-sdk/blob/d47ac6cbdf915a7aa9091e41c0a33384548324bf/test-fixtures/e2ee-v4.json) and [proxy vectors](https://github.com/nearai/inference-proxy/blob/90369069c17ed643dabe7091c280746721551343/tests/fixtures/e2ee-v4.json) match byte for byte for ECDSA and Ed25519. | These vectors test the protocol. They do not identify a deployed key or establish which replicas serve a route. |
| Request | The [SDK](https://github.com/nearai/inference-sdk/blob/d47ac6cbdf915a7aa9091e41c0a33384548324bf/go/e2ee_v4.go#L127-L146) authenticates the suite, reply key, endpoint path, outer model and stream flag. The sealed frame contains a timestamp, a separate 16-byte nonce and the request JSON. | Confirm the authenticated path and model across each relay. The chat path suffix does not bind the authority. |
| Streaming | The [SDK reader](https://github.com/nearai/inference-sdk/blob/d47ac6cbdf915a7aa9091e41c0a33384548324bf/go/e2ee_v4.go#L629) checks event order and the encrypted end count before completion. An abort fails the stream. | Venice Qwen3.8 completed a live stream. Teep does not authenticate a receipt. |
| Forwarding | The [reference proxy](https://github.com/nearai/inference-proxy/blob/90369069c17ed643dabe7091c280746721551343/src/routes/chat.rs#L128-L190) can change cache isolation and tool arguments after decryption. | A hash of the sealed request cannot establish the bytes sent to the engine. Verify the forwarded bytes separately or record the gap. |

| Candidate | Evidence and next check |
| --- | --- |
| Venice | Five dstack routes advertise `near-v4` alongside `v1`. The controlled GLM comparison (superseded scratch capture omitted; see `internal/integration/testdata/`) returned mixed gateway and model evidence above the original 1 MiB limit. The signed model keys (superseded scratch capture omitted; see `internal/integration/testdata/`) match the layout without TLS binding. The five reports repeat two instance IDs. No gateway or model TLS fingerprint appeared even when requested. The [migration guide](https://docs.venice.ai/guides/features/e2ee-migration.md) specifies the relay headers and upstream model. Preserve the NEAR TLS requirements. |
| NEAR Cloud and Direct | Compare the [SDK](https://docs.near.ai/cloud/inference-sdk/index), [Cloud envelope checks](https://github.com/nearai/cloud-api/blob/b4b9b804d6f2f6a97336c12a3888b1e5e3be214d/crates/api/src/routes/common.rs#L177) and [gateway gaps](../attestation_gaps/near_gateway_integrity.md). Teep defaults to [v3 field encryption](../api_support.md). Establish v4 support, endpoint access, replica coverage and key modes separately for each route. |
| Phala Cloud and other relays | [Phala documents ACI](https://docs.phala.com/phala-cloud/confidential-ai/confidential-model/how-it-works) for its inference service. The [Phala Cloud captures](../providers/phalacloud/phalacloud_support.md#tls-and-e2ee) identify canonical ACI suites. They do not establish NEAR v4 forwarding. Require a documented route, protocol selection, attested model key and matching response before adding any relay. A model name, OHTTP key, signing algorithm or shared upstream supplier is insufficient. |

1. Record the authority, external and attested model IDs, version, signing algorithm, endpoint, client nonce, gateway evidence, model batch and key lifetime for each candidate. Compare one variable at a time. Check all required replicas, key custody and the binding between the selected key and the verified batch. Reuse [NEAR evidence parsing](../../internal/provider/nearparse/) where the fields agree. Reject missing evidence and ambiguous selection before sending. Use offline fixtures or explicitly authorized probes only.
2. Compare the [Go reference](https://github.com/nearai/inference-sdk/blob/d47ac6cbdf915a7aa9091e41c0a33384548324bf/go/e2ee_v4.go) with each route. Check the authenticated endpoint path, outer model and stream flag, reply key, request nonce, padding, allowed clear metadata and encrypted end marker. Compare buffered and streamed responses, tool arguments in both directions, and model and gateway receipts over the exact bytes. Identify any permitted transformations and record unverifiable steps as gaps. Verify the stale-key rejection and replay contract independently of invalidation.
3. Use the same vectors for each proposed adapter. Include changed paths, substituted keys, mixed batches, altered ciphertext, missing or reordered frames, truncated streams, receipt mismatches and concurrent routes. Require zero unauthorized sends, no unverified output, no downgrade and no cross-route reuse. Document which operators can see each field and which evidence remains unavailable.
4. Record each behavior as shared, route-specific or unconfirmed. If implementations agree, reuse the sealed request and response implementation under [E2EE](../../internal/e2ee/) and common verification for identical evidence and receipts. Select capabilities at [construction](../../internal/provider/registry/registry.go). Keep only demonstrated differences such as discovery paths, headers and routing identifiers in adapters. Obtain design review before implementation. Do not add a Venice-only copy or infer compatibility from a successful chat.

For ACI, reuse [canonical verification](../../internal/provider/aci/canonical.go)
and session and receipt handling only where authenticated evidence supplies
the required bindings. Keep Venice compatibility evidence separate. Defer
Venice-specific canonical integration until [Phase 5](#phase-5--canonical-venice-aci1-service)
has the service evidence. Neither protocol substitutes for the other.

## Phase 4 — Authorization reuse and request outcomes

The [registry](../../internal/provider/registry/registry.go) selects
`AuthorizationKeyVenice` without TLS binding. Encrypted requests use the
[authorization store](../../internal/proxy/authorized_route.go) to publish
the verified key, report, route and validity as one generation.
Explicit E2EE opt-out now shares [`authorizationStore`](../../internal/proxy/authorization.go) without key pinning.

Update the Venice guide and [retry](../transport/retries.md) and [testing](../transport/testing.md) references with each change. In 4b check the gap reports for claims about freshness, key rotation and workload changes during authorization reuse. Keep cache behavior and 4c quota handling in the transport and provider guides.

1. **4a — Request policy before migration.** Preserve one Venice inference attempt and one standalone probe. The [authorized path](../../internal/proxy/authorized_inference.go) can retry connection failures and recognized rejections.

   Keep permission to replay separate from invalidation in `authorizedRoundtrip`, `authorizedAttempt` and [KeyRejection](../../internal/provider/key_rejection.go). For [#151](https://github.com/13rac1/teep/issues/151), accept only documented rejection types for the actual route. Do not infer key rejection from status alone or error prose.

   Invalidate only the used generation on a recognized rejection, decryption failure or unchecked 2xx other than 200. Require fresh verification for subsequent use. Test one attempt even before response headers, encrypted streams, non-streaming replies, malformed rejections, redirects and late failures after replacement.
2. **4b — Admission and dispatch.** At the baseline the registry sets `AuthorizationKeyNone`. Select an explicit key kind for Venice and test `validateAuthorizationKey`.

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

   **Decision.** Use the [bounded delay](../transport/retries.md#venice-attestation-cooldown) in both existing scopes. No verified production response establishes a wider quota or a recovery interval. The [Venice migration guide](https://docs.venice.ai/guides/features/e2ee-migration.md) describes an attestation quota of ten requests per minute per IP. Confirm which paths share the quota before changing cache scope. Compare the [30-second negative cache](../../internal/proxy/proxy.go) and attestation retries with the documented quota scope, dated 429 headers and recovery times. Distinguish account-wide limits from model limits before changing those bounds. Prevent an untrusted reply from disabling protection or extending refusal indefinitely. Keep the current failure policy for absent or invalid hints.

   Test seconds, HTTP dates, past and excessive values, overflow, concurrent misses, expiration and unrelated progress. Do not retry inference or extend key lifetime.

**Acceptance.** Exercise simultaneous dstack and compatibility requests under `-race`. Test cancellation, approval withdrawal, NRAS rechecks before publication, expiry, eviction, replacement, missing SPKI, unsupported endpoints and explicit E2EE opt-out. Check `/v1/tee/report`, Explore and verify for consistent results.

Assert no cross-model key reuse, stale publication, duplicate inference or invalidation of another generation. Check connection setup failures, progressing and stalled streams and unrelated models independently.

## Phase 5 — Canonical Venice ACI/1 service

### Compatibility key pins

**Decision.** Keep the v1 route. A different URL alone cannot establish
v2.1 support. A documented Venice endpoint could supply the required
[canonical statement](../../internal/provider/aci/canonical.go) if it
binds the complete keyset digest and a fresh client nonce. Establish that
binding before testing an encrypted v2.1 chat. Then verify session selection
and the signed receipt through the relay.

The Qwen capture (superseded scratch capture omitted; see `internal/integration/testdata/`) and the four ACI responses
in the initial survey (superseded scratch capture omitted; see `internal/integration/testdata/`) contain the same
declared keyset digest, secp256k1 key, both X25519 entries and Ed25519
receipt key. These values do not distinguish models. Neither the
[stable](../../internal/integration/testdata/current/phalacloud_aci/)
nor the [rapid](../../internal/integration/testdata/current/phalacloud_aci_rapid/)
canonical fixture supplies a matching keyset or v2.1 public key.

For Qwen, the [Venice binding](../../internal/provider/venice/reportdata.go)
checks the secp256k1 address and client nonce in the signed quote. The
quote does not match the canonical statement over the recomputed keyset
digest and that nonce. The [keyset verifier](../../internal/provider/aci/keyset.go)
checks the secp256k1 custody chain. The separate [X25519 role signature](../attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody)
covers a secp256k1 counterpart. Copying the advertised X25519 key into
local policy could detect later changes but cannot authenticate the
original key. [Key admission](../../internal/attestation/report.go)
therefore supplies no v2.1 key. No v2.1 chat was sent.

**Unverified live observations, 25 December 2026.** Two public Qwen
attestation GETs to the documented endpoint returned HTTP 200. Each used
a fresh nonce. Both passed the offline quote signature, certificate chain,
Venice binding and keyset checks. Neither matched the canonical statement.
Both digests differed from the December 24 Qwen capture. The second
response retained all four public key entries by algorithm and value
but had a different `not_after`. Pinning the captured digest would reject
that response. These checks did not establish a key rotation schedule
or verify live revocation status. Add redacted captures at deployment
confirmation before relying on these observations.

### Independent operator pins

**Decision.** Keep the [gateway identity pairs](../../internal/provider/aci/keyset.go)
and [measurement policy](../measurement_allowlists.md#gateway-policy).
The [route configuration](../../internal/config/venice_routes.go) selects
a model, alias, protocol and format. Neither it nor the measurement
policy selects an independently authenticated X25519 key. Do not import
one from the survey or make a successful probe a trust decision.

An independent pin could restrict which authenticated v2.1 key an
operator accepts. No independent source for such an approval has been
established. Before adding a pin, identify the approver, how the
operator authenticates the approval, its validity period and the
rotation and withdrawal procedure. [PR 190](https://github.com/13rac1/teep/pull/190)
discusses [signed distribution and gateway identities](https://github.com/13rac1/teep/blob/085795a90102b20737cac3988196c313b7e03822/docs/plans/signed_allowlist_updates.md#L409-L423).
A distribution signature alone cannot establish the [KMS relationship](../attestation_gaps/dstack_kms_key_custody.md#aci-x25519-custody).

For a future policy, bind the provider, authority, model and upstream
alias to the exact suite, key ID, public key and validity interval.
Check the X25519 purpose, secp256k1 counterpart and actual verified KMS
root and application pair together. [`verifyCanonicalSelection`](../../internal/provider/aci/keyset.go)
checks the role chain but does not retain its recovered root. Compare
that result before discarding it or retain it as verified evidence.
Refuse an expired, absent or conflicting required pin before sending.
Require a fresh authorization on policy change. Never select v2 or a
compatibility route to satisfy a v2.1 pin.

Keep operator approval separate from `aci_keyset_binding` and
`aci_x25519_derivation`. The [suite check](../../internal/attestation/report.go)
currently requires an explicit exception for the failed derivation check.
Revisit that condition only if a trusted authority proves the derivation.
An operator pin cannot replace session selection or a signed receipt.

### Current acceptance

1. **5a — Compatibility reporting.** Serve the authenticated secp256k1
   routes under default policy. Report missing session and host evidence
   as allowed failures for both compatibility variants. Record receipt and
   forwarded request failures separately on completed exchanges. Keep
   them pending without activity. Refuse before sending when an operator
   requires evidence that this protocol cannot supply.
2. **5b — Independent evidence.** Compare fresh public gateway statements
   with Venice evidence. Document which claims each signature covers.
   Do not add a network dependency or trust an advertised key on first use.
3. **5c — Interoperability.** Test encrypted buffered and streaming chat
   for both report models. Verify strict refusal, replay and isolation.
4. **5d — Demonstration.** Document how to reproduce the findings with
   default verification and user traffic. Audit the guides and gap reports.

These checks complete the current scope even if Venice never supplies a
canonical route. Keep missing proof visible under `allow_fail`. A failed
factor cannot supply a key for encryption.

### Public gateway comparison

**Unverified live observations, 25 December 2026, 17:50 UTC.** Concurrent
public GETs used distinct client nonces for Venice Qwen and the
[Phala gateways](../providers/phalacloud/phalacloud_support.md)
`tee.redpill.ai` and `inference.phala.com`. Both gateway reports included
`ohttp-mlkem768-x25519-hkdf-sha256-aes-256-gcm` alongside v2.1.
[Canonical selection](../../internal/provider/aci/canonical.go) checks
the OHTTP entries and requires v2.1 for this combination. A separate diagnostic decoded the statements without
selecting a suite. It checked offline quote signatures and certificate
chains, nonce bindings, event log replay and the two gateway TLS keys.
Both signed statements bound the digest that Venice advertised. Expiry,
v2.1 and receipt keys and IDs matched. Venice bound the secp256k1 address
and nonce. No check authorized a session or sent inference traffic.

The [18:08 UTC samples](../attestation_gaps/aci_gateway.md#aci-encryption-suites)
repeat the signed statement comparison. Run
`go test -race -count=1 -run '^TestPublicACIStatementComparison$' ./internal/provider/aci`.
The extracts omit TLS peer data and event logs. Before using a
second authority, establish a trusted route mapping and verify full
policy, custody, lifetime and suite selection. A matching sample does
not prove session selection, receipt delivery or future key equality.

### Service evidence

The following requirements apply only to future canonical deployment.

**Deployment requires Venice evidence.** Reuse the shared ACI path. Defer Venice-specific implementation until the service requirements below are confirmed. Keep unconfirmed routes unavailable. On 2026-12-24 the [Venice TEE guide](https://docs.venice.ai/guides/features/tee-e2ee-models) documented `https://api.venice.ai/api/v1/tee/attestation` with model and nonce. The Phase 1 survey confirmed this endpoint. Requests with fresh nonces to `/api/v1/aci/attestation` and `/v1/aci/attestation` on the same authority both returned HTTP 404. Public GETs with fresh nonces on 25 December 2026 returned the same statuses.

The 404 observations have no committed capture and remain unverified. At deployment confirmation, retain the documented authority, method, path, time and status with fresh evidence. The earlier checks cover only those paths on that host. They do not establish a domain change or exclude a separate canonical service. Do not send credentials to an inferred hostname. Record observed service behavior in the provider guide and missing verification guarantees in the relevant attestation gap report.

Require a documented service authority, trusted model-to-format mapping and redacted captures of canonical evidence, v2.1 forwarding, session selection and receipts. Verify them against `spec/aci.md` and `spec/e2ee-v2.md` at the Phase 2 reference revision. Keep current compatibility support until an explicit deployment change.

Never probe and downgrade at runtime.

1. **Session verification.** Assess [#302](https://github.com/13rac1/teep/issues/302) before sharing [ACI session handling](../../internal/provider/aci/session.go) across providers. Reject malformed lists in full.

   **Session assessment.** [Issue 302](https://github.com/13rac1/teep/issues/302) reports mixed Phala Cloud lists with a `proxy_image_sha256` binding. The [parser](../../internal/provider/aci/session.go) rejects an unknown binding and propagates the entry error to the list. The issue proposes refusing only the affected entry. It does not supply the extension specification or establish independent selection for Venice.

   **Point of discussion.** The pinned ACI specification (§8.2 and Appendix B) treats unknown binding types as unenforceable. Obtain the extension specification and mixed session captures. Distinguish multiple binding alternatives within one session from separately selectable sessions. Determine whether teep can refuse the whole affected session while independently proving other sessions. Preserve the existing refusal until resolved. Never discard an entry silently or select an unsupported binding.

   Check [#303](https://github.com/13rac1/teep/issues/303) separately if Venice publishes that verifier type. Require full verification for each evidence type added. [PR 306](https://github.com/13rac1/teep/pull/306) resolved [#301](https://github.com/13rac1/teep/issues/301) for Phala Cloud.

   Do not copy its `aci_session_host_attested` waiver. In the ACI gateway assessment, distinguish session evidence from a fresh client challenge to the serving host. Check which GPU and host binding claims the selected sessions support.
2. **Canonical route and receipts.** Enable the complete path in one coherent change. Bind the canonical keyset digest and client nonce through `ParseCanonical` and `StatementReportDataVerifier`.

   Require v2.1 and enforce the authenticated keyset lifetime. Reject a canonical route with `e2ee = false` before dispatch. Phase 4b's report-cache opt-out applies only to the earlier formats. Retain dstack for its designated routes. Scope `RouterEvidence` and `ACISessions` behavior to the immutable route.

   Keep authorizations model-specific unless the protocol proves which gateway evidence is safe to share. Never share model sessions, results or receipts.

   Treat upstream session evidence as a snapshot. Verify its own nonce binding without attributing the client's fresh gateway challenge to the upstream host. Verify sessions, pin the accepted set through `provider.aci_session_ids` and check actual use in the signed receipt. Use the route's authorized client in [receipt retrieval](../../internal/proxy/receipt.go). Require the matching model, keyset, request and response bindings.

   [Receipt verification](../../internal/provider/aci/receipt.go) compares the top-level model and checks the cited session and its time. It requires `upstream.verified.model_id` to equal the requested model. No alternate Venice mapping is trusted. Obtain the provider's alias rules and establish a trusted mapping between the requested model, accepted session and upstream identifier before enabling the route. Do not assume the identifiers are identical.

   Require the signed `request.forwarded` event for successful aggregated requests (ACI §§7.4–7.5). A refusal before dispatch has no such event. Compare the received and forwarded hashes and document which rewrites the route permits. A difference alone does not identify what changed. Apply the separate transformation policy in 2r. Refuse a known mismatch or an enforced failure. Test missing forwarding evidence, permitted rewrites and refusals in both response modes.

   ACI §7.5 permits several attempts. Require the signed evidence to identify the attempt that served the response. Its required, verified event must bind the model and pinned session together, with the session valid at `served_at`. Reject ambiguous or contradictory results. Test mixed successes and failures in both orders and ensure separate events cannot jointly satisfy the check.

   Test a valid alias, an unknown alias and a correctly signed receipt with the expected top-level model but a different upstream model. Reject a missing or inconsistent binding. Record what remains a gateway assertion in [ACI gaps](../attestation_gaps/aci_gateway.md). Revisit the Venice assessment decision for alias and relay limits. Distinguish the signed model identifier from proof of the loaded weights.

   Replay the Phase 2e header, request hash and receipt tests with canonical Venice evidence in serve and verify. Require refusal before transmission if teep cannot reproduce the expected request hash.

   Reject a missing TLS identity wherever TLS binding applies.
3. **Documentation audit for current and future routes.** Reconcile [API support](../api_support.md), the Venice guide, README files and all affected [gap reports](#attestation-gaps-in-each-phase) against source and fixtures. Compare dstack, compatibility and canonical results separately. Record default refusal separately from the two allowed echo failures under the explicit test policy below. Keep deployment and specification claims consistent with their cited revisions.

   For [#311](https://github.com/13rac1/teep/issues/311) distinguish the forwarded body hash from the sampling values applied by a backend. For [#317](https://github.com/13rac1/teep/issues/317) check affected factor names, counts, scope and defaults.

### Phase 5 validation with explicit configuration

A canonical report has no nonce echo. [Both echo checks](../../internal/attestation/report.go) fail even when the [canonical statement](../../internal/provider/aci/canonical.go) binds the client nonce and keyset. Venice enforces both by default. Keep these defaults. Enable a canonical route only after demonstrating both default refusal and success under the following explicit operator policy.

- **Default controls.** With no TOML override, check that both `nonce_match` and `gateway_nonce_match` fail and block canonical service. Assert zero synthetic and user inference POSTs and no authorization publication. Run dstack and compatibility controls in separate processes with their normal policies. Test missing and mismatched required echoes.
- **Configured test.** Use a private test environment with fresh caches and only the test caller able to reach the listener, including Explore. Limit inputs to a trusted canonical authority and exact model. Use a private TOML file with `[providers.venice]`, `api_key_env = "VENICE_API_KEY"` and `e2ee = true`. Set `allow_fail` to the full reviewed canonical list plus only `nonce_match` and `gateway_nonce_match`. Check the exact list against the running revision. If the X25519 derivation proof is unavailable, include the separate 2e exception in that canonical list. Assert a visible failed derivation factor. Repeat without that exception and require refusal before inference or publication. Never extend the exception to the mandatory signature chain or key binding. Include a credential-free example and the risks in the Venice guide.
- **Scope.** [`MergedAllowFail`](../../internal/config/config.go) replaces the defaults for every Venice format. Both ACI variants use `FormatACI1`. Never use this override for mixed traffic. Isolation limits test inputs only. A production deployment needs a trusted canonical-only route restriction before using this list. Keep the earlier formats on their own defaults.
- **Required evidence.** Keep both echo failures visible. Require successful gateway quote and client-nonce REPORTDATA verification, the mandatory key bindings in 2e, a separate derivation result, host-attested sessions, actual v2.1 decryption and a matching receipt. Enforce TLS identity wherever required. Test a wrong nonce in the signed statement, a substituted keyset, missing host evidence and invalid custody with the same TOML. Require refusal before inference or publication. Test receipt failures separately after transmission.

After deployment confirmation and live authorization, set `TEEP_CONFIG` to that file and `VENICE_CANONICAL_MODEL` to the confirmed model. Run both commands with the same environment.

```sh
go run ./cmd/teep verify venice --model "$VENICE_CANONICAL_MODEL"
go run ./cmd/teep serve
```

Exercise streaming and non-streaming synthetic chat through the isolated server. Record the effective policy, route, redacted captures and factor outcomes separately from default runs. Use production configuration loading in integration tests. Do not inject waivers in helpers or set `--force` or `--offline`. Clear the override before broader checks. Report configured success and default refusal separately at the final boundary. Neither a default change nor a repository rule change is required for this acceptance.

**Additional canonical acceptance.** Require replay and authorized live integration for canonical and dstack routes. Test host-attested success, gateway-only refusal, missing sessions, malformed bindings, key substitution, downgrade attempts, missing request hash, receipt mismatch and failure for both streaming modes. Interleave models under `-race` and prove that one model cannot use another model's sessions or receipt.

Preserve the single-attempt policy.

## Final integration and plan removal

Review Phases 4–5 and all fixes under the [same boundary procedure](#intermediate-integration-boundary) as Phases 1–3. Repeat the independent gap review, including earlier claims affected by reuse or canonical service. Require `make check`, applicable integration and report evidence, and no unresolved material findings. If current compatibility service remains blocked, keep the plan active or explicitly agree on a narrower scope and preserve outstanding work in a separate active plan.

Never mark unavailable checks as passed.

Keep this plan through validation and user review. Run an independent whole-changeset review of `git diff 303e2d91..HEAD` with prior findings, tests and owning documents under [planning](../workflows/planning.md). Resolve material findings and repeat the review within the [review limits](../workflows/review.md).

After all required reviews pass, check that every remaining limitation and allowed failure has an owner. Verify the [gap index](../attestation_gaps/README.md), provider links and evidence citations. Move required redacted captures into maintained fixtures and preserve cited public evidence or pinned sources, including independent lookups. Keep signed bytes intact. Update citations and rerun the affected offline checks against the retained evidence before removing superseded samples.

Move any remaining contracts into their owners. Update inbound links and dependent plans, remove superseded samples and this plan, then commit the cleanup. Check local links and `git diff --check`. Independently review the complete plan-free diff and confirm that each retained claim can still be checked without the plan.

## Separate enforcement proposals

Keep current defaults in this work. For any promotion obtain explicit authorization and submit a separate PR with live evidence that every relevant instance passes the factor under production policy. Record remaining failures in the provider gap guide.

- For `nvidia_signature` and `nvidia_nonce_client_bound`, require actual signature verification and binding to a client-generated nonce on every relevant instance. Payload presence alone is insufficient.
- For `e2ee_usable`, resolve [#278](https://github.com/13rac1/teep/issues/278) and demonstrate verified encrypted operation across applicable routes. A successful probe on one model cannot qualify the fleet.
