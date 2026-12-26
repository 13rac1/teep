# Independent Subagent Review Workflow

Use independent subagents for design challenge, audits, and implementation
review as a normal part of engineering work, without waiting for a separate
delegation request. Scale review to the change.

Use this workflow alongside [AGENTS.md](../../AGENTS.md), the owning rule
documents listed in
[the owning document map](../writing_style.md#owning-document-map), and, for
staged multi-phase work, [the planning workflow](planning.md). This document
owns local independent review isolation, reviewer briefs, `--fixup` tracking,
integration-boundary review, squashing mechanics, convergence limits, and
review methods; `planning.md` links here rather than duplicating these rules.

## Independent Subagent Review

### Scope, isolation, and briefs

- **Applies independently of plans:** Run independent review for non-trivial
  code, attestation, cryptography, transport, configuration, or substantive
  documentation changes, including standalone fixes and single-commit work that
  need no plan file. Only trivial edits (typos, comment wording, or isolated
  minor test adjustments) skip independent review.
- **Pre-implementation design review:** Before substantive implementation or
  architectural changes, have an independent design reviewer challenge scope,
  approach, trust boundaries, and necessity. The reviewer verifies assumptions
  against the codebase and provider captures, checks that proposed behavior,
  tests, and documentation agree, identifies removable responsibilities, and
  tests whether a simpler design suffices. Resolve material findings before
  building on that decision.
- **Fresh, non-author isolation:** Every independent review or audit must run
  in a newly spawned subagent with a fresh conversation and no prior turns or
  inherited history, so prior context and authorship do not bias the reviewer
  toward the author's assumptions or hide missed defects. Give the subagent the
  parent's full inherited capability set (shell commands, Git history,
  scripting, MCP tools, and network access — not a limited "read-only"
  subagent type that blocks those capabilities — so the reviewer can run
  `git diff`, inspect history, and verify source claims directly), and instruct
  it in its brief to perform a read-only review without modifying files or
  repository state. Never reuse the implementation agent or a prior review
  conversation, and never have a reviewer review changes they suggested.
- **Broad review scope and additive coordinator guidance:** Every independent
  review verifies compliance with `AGENTS.md` and the owning rule documents
  for the changed subsystems (such as
  [docs/sensitive_data.md](../sensitive_data.md),
  [docs/testing.md](../testing.md),
  [CONTRIBUTING.md](../../CONTRIBUTING.md),
  [docs/providers/README.md](../providers/README.md),
  [docs/transport/README.md](../transport/README.md), and
  [docs/writing_style.md](../writing_style.md)) and inspects freely for any
  other bugs, concurrency races, security flaws, edge cases, or simpler
  alternate designs — never limiting the review to a fixed checklist.
  Pre-existing bugs, simplification opportunities, and documentation or
  writing-style issues encountered in touched or surrounding code are valid
  findings (existing code is not precedent). Significant pre-existing bugs or
  rule violations noticed elsewhere in the repository are also valid findings;
  do not expand reviews to search unrelated code for minor edge cases or minor
  style issues so reviews stay focused and proportional to the change.
  Coordinators are encouraged to add targeted review questions, risk areas, or
  audit angles to the brief as suggestive, additive focus areas without
  restricting what the reviewer may examine or report. When running parallel or
  multi-angle audits, assign distinct audit questions as additive focus areas
  (never exclusively) so each auditor still inspects freely for other defects
  and prior issues, and have each auditor flag scope or method gaps.
- **Coordinator responsibilities and self-contained briefs:** The coordinating
  agent integrates findings, parallelizes independent analysis where useful,
  assigns clear file ownership for delegated edits, avoids fixed reviewer
  counts or duplicate checks without a concrete reason, and owns completion.
  Keep reviewer briefs factual rather than persuasive: supply user intent,
  constraints, scope, starting baseline SHA, exact reviewed commit SHA or
  uncommitted snapshot (including new files), preserved security invariants,
  active plan (when reviewing planned work), owning documentation, validation
  evidence, and known gaps, with access to the checkout and Git history.
  Include prior findings when the review needs them (such as fixup reviews and
  integration-boundary checks for recurring causes), and omit them when
  requesting an independent pass without prior findings.
- **Uncommitted snapshots:** When reviewing an uncommitted snapshot, identify
  the base SHA, exact diff, and contents of new files. Correct findings in the
  uncommitted patch, then independently review the resulting commit SHA once
  committed; an uncommitted review does not replace reviewing the committed SHA
  because staging errors, omitted new files, or last-minute edits can change
  what is committed in Git.

### Per-commit and fixup tracking

- Independently review each phase commit SHA, each review round's `--fixup`
  commit(s) (multiple `--fixup` commits produced from one review round may be
  reviewed together in one pass), and each standalone fix commit as work
  progresses. Each `--fixup` or standalone fix review verifies the fix (and
  its regression coverage for code or behavioral defects) and checks the
  touched package or document and immediate siblings or callers for the same
  defect class. When a `--fixup` or standalone fix corrects a defect at a split
  or duplicated trust boundary (see
  [Simplification and complexity challenge](#review-method-and-findings)), flag
  the split boundary itself as a finding so recurring failure classes trigger
  consolidation instead of another local patch. Treat the **3-fixup limit**
  (a third `--fixup` commit for the same failure class or split boundary on the
  same branch) and the **3-bugfix limit** (a third standalone `fix` commit for
  the same failure class or split boundary on the same branch) as immediate
  triggers to stop incremental patching and run an **automatic fresh
  independent review for simplification, complexity, consolidation,
  over-engineering, and design alternatives** before committing a fourth local
  patch. Use that review's concrete options to collapse the shared boundary
  directly (or schedule a focused consolidation commit or phase) within
  authorized scope, or present actionable redesign options immediately to the
  user so repeated point fixes do not hide a missing shared owner.
- Address review findings for defects introduced by commits in the current
  series with `git commit --fixup=<introducing-SHA>`, including a regression
  test that fails without the fix (for code or behavioral defects). Put each
  standalone bug fix, pre-existing bug, or significant unrelated rule violation
  discovered during other work in its own commit named as a fix in the subject
  (when addressed), with a failing-without-fix regression test (for code or
  behavioral defects) and updated docs, so each bug fix stays independently
  reviewable, bisectable, and cherry-pickable without mixing in unrelated
  refactors or features.
- Keep `--fixup` commits unsquashed until the next **integration boundary** (a
  named intermediate integration boundary in a large multi-phase plan, the
  final integration boundary in a smaller plan, or before final handoff for
  multi-commit standalone work) so the boundary reviewer can identify clustered
  defects and check for recurring causes before commits are squashed.

### Integration boundaries and simplification

- At each integration boundary, run a fresh independent review over the
  accumulated commits since the previous boundary (or baseline), the full
  unsquashed `--fixup` set, complete call chains, validation evidence, and all
  prior findings, plus an **independent bugfix consolidation pass** over all
  standalone `fix` commits (pre-existing or unrelated bugs found during testing
  or review) accumulated in the boundary **and across the branch since the
  starting baseline (`git log <base>..HEAD`)**. Grouping standalone `fix`
  commits across boundaries identifies recurring structural causes that
  accumulate across phases even when fewer than three occur inside one
  boundary; check for recurring causes, cross-phase interactions, coverage
  gaps, and complexity, simplification, or alternate-design opportunities.
- Treat a large or clustered set of `--fixup` commits or standalone `fix`
  commits touching the same boundary or failure class as a strong signal that
  the approach or implementation is too fragile or too complex. When that
  happens, the reviewer must diagnose the underlying pattern and propose
  concrete, simpler alternate designs that collapse the shared boundary
  (naming what state, checks, or branches can be removed or unified while
  preserving security invariants).
- When a simpler design removes the recurring failure class, refactor or
  replace the fragile code (updating the plan or scheduling a focused
  consolidation phase if needed) instead of adding more incremental fixups or
  point fixes. In each boundary fix round, commit fixes or refactors for
  series-introduced work as `--fixup` commits targeting the introducing phase
  commit (or `git commit --fixup=amend:<superseded-SHA>` when replacing an
  entire phase), and commit boundary consolidation for clustered pre-existing
  standalone fixes as a dedicated consolidation commit or phase. Run one fresh
  boundary re-review covering both the new commits and the updated boundary
  diff until zero unresolved material findings remain. If the coordinator
  declines a proposed alternate design, record why the current design is
  necessary.

### Local-branch squashing and post-squash review

- **Local-branch squashing boundary:** Only squash `--fixup` or `--fixup=amend`
  commits within the local unpublished working branch. Never rewrite commits
  prior to the working branch's starting baseline or any shared, pushed, or
  open-PR history without explicit user authorization (which breaks
  collaborator checkouts and invalidates open PR review context). On a pushed
  or open-PR branch without rewrite authorization, put fixes in normal
  follow-up commits rather than `--fixup` commits.
- **Boundary squash and post-squash pass:** Once the integration-boundary
  review converges, squash any `--fixup` or `--fixup=amend` commits in the
  boundary into their introducing or superseded commits on the local
  unpublished working branch. When amending a full phase, replace the
  superseded commit's message; keep plan commits, logical implementation
  commits, and standalone pre-existing bug-fix commits clean and intact (do not
  squash away plan commits so planned design decisions stay visible in
  history). When a different agent authored a fixup commit,
  preserve and append its `Co-Authored-By:` trailer to the original commit
  message when squashing so cross-agent review fixups stay clearly tracked.
  Then verify tree parity
  (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated checks
  (`make check` for code changes, or link checks and `git diff --check` for
  doc-only changes), and run a fresh independent **post-squash review** on the
  resulting clean squashed commits. Run both the pre-squash boundary review
  (over unsquashed `--fixup` commits for pattern matching) and the post-squash
  review (over clean squashed commits) because each form reveals different
  bugs.
- **Zero-fixup boundary:** If zero `--fixup` or `--fixup=amend` commits were
  produced in the boundary, no squash or post-squash review is needed.
- **Post-convergence defects (post-squash, whole-changeset, or cleanup):** If a
  post-squash review, whole-changeset review, or plan-free cleanup review finds
  a material defect after the pre-squash boundary pass has already converged,
  resolve a defect introduced by the series with `--fixup` and squash into the
  introducing or cleanup commit on the local unpublished branch. On a pushed or
  open-PR branch without rewrite authorization, use a normal follow-up commit
  instead, and put any newly discovered pre-existing bug in its own standalone
  fix commit per [per-commit and fixup tracking](#per-commit-and-fixup-tracking).
  After resolving the defect, verify tree parity
  (`git diff <pre-squash-HEAD> HEAD` is empty) when squashing, rerun
  invalidated checks, and re-review the resulting clean diff in one pass under
  the 3-review-round limit below. An optional late-stage simplification may be
  accepted once (following the same commit or squash, tree-parity verification,
  invalidated check reruns, and combined re-review); defer further optional
  simplifications on subsequent rounds rather than re-triggering the loop.

### Convergence limits and combined-diff exceptions

- **Convergence and escalation limit:** Base loop limits on **review rounds**
  (not `--fixup` commit count, since one review may produce multiple separate
  `--fixup` commits across different introducing commits). To prevent unbounded
  repeated revisions and unresolved architectural tradeoffs from looping without
  human judgment, cap automatic convergence loops at **3 review rounds** per design
  review, per phase, per standalone single-commit series, per integration
  boundary, per post-squash loop, per whole-changeset loop, or per cleanup
  loop. Reaching the **3-review-round limit** (unresolved material findings
  after 3 review rounds, or successive reviewers oscillating between competing
  design or simplification tradeoffs) automatically triggers **one fresh
  independent review for simplification, complexity, consolidation,
  over-engineering, and design alternatives** (rather than another incremental
  patch round), then stops looping and escalates to the user with those
  actionable options alongside the concrete tradeoffs and remaining findings so
  the user can choose a path immediately. All three caps — the 3-review-round
  limit, the **3-fixup limit**, and the **3-bugfix limit** (see
  [per-commit and fixup tracking](#per-commit-and-fixup-tracking)) — trigger
  this automatic fresh independent review; when the 3-review-round limit is
  also reached alongside a 3-fixup or 3-bugfix trigger, stop looping and
  escalate to the user after the review rather than starting another patch
  round.
- **Combined-diff review requirement:** Before completion, ensure a fresh
  independent review covers the net combined diff from the starting baseline
  (`git diff <base>..HEAD`). Per-commit approval never replaces combined
  review, because cross-commit interactions, cumulative complexity, and missed
  call-site updates often appear only in the net diff, with two narrow
  exceptions:
  - **Small single-commit standalone work:** One review may cover both the
    exact SHA and the combined state when its brief and inspection explicitly
    examine both. If Round 1 finds defects, commit the `--fixup` commit(s) and
    review them in Round 2. If Round 2 is clean, squash into the introducing
    commit on the local unpublished branch, verify tree parity
    (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated checks
    (`make check` for code changes, or link checks and `git diff --check` for
    doc-only changes), and run one fresh post-squash review on the clean
    squashed commit without a separate pre-squash boundary pass. If Round 2
    still finds unresolved material defects, address them with `--fixup` or
    refactor and run the full integration-boundary simplification review as
    Round 3. If Round 3 converges cleanly, finish with the boundary squash,
    tree-parity check, invalidated check reruns, and post-squash review. If
    material findings still remain after Round 3, or if reviewers oscillate,
    run one automatic fresh independent review for simplification, complexity,
    consolidation, over-engineering, and design alternatives, then stop and
    escalate to the user with those actionable options.
  - **Unchanged single-boundary diff:** Skip a duplicate pre-cleanup
    whole-changeset review when a post-squash (or zero-fixup) final boundary
    review already examined the unchanged net diff (`git diff <base>..HEAD`) as
    a single unit with no subsequent non-plan edits. That prior review must
    have covered required plan-completion validation (`make integration` and
    `make reports` when required), acceptance criteria, dependent plans, and
    writing-style compliance. This exception does not skip the post-deletion
    plan-free cleanup review in
    [planning.md](planning.md#complete-the-plan-and-clean-up).

## Review Method and Findings

- **Independent assessment and source verification:** Record an initial
  assessment before consulting the author's rationale or prior findings (when
  supplied), then reconcile it with prior findings and fixups. Check the
  change against `AGENTS.md` and the owning rule documents for the touched
  subsystems (such as [docs/sensitive_data.md](../sensitive_data.md),
  [docs/testing.md](../testing.md),
  [docs/transport/README.md](../transport/README.md),
  [docs/providers/README.md](../providers/README.md),
  [CONTRIBUTING.md](../../CONTRIBUTING.md), and
  [docs/writing_style.md](../writing_style.md)).
  Treat commit messages, plan rationale, documentation
  statements, and prior approvals as statements to verify against the diff and
  codebase rather than evidence of correctness. Trace surrounding callers,
  complete call chains, failure paths, unchanged high-risk boundaries
  (attestation enforcement, TLS and E2EE binding, concurrency locks,
  [routing](../providers/README.md#routing-and-discovery-invariants),
  and documentation handoffs), concurrency interactions, cited captures, pinned
  `go.mod` dependencies and supported Go versions in `.github/workflows/ci.yml`,
  and test coverage directly. Verify unfamiliar Go language or library features
  against `go.mod` and `.github/workflows/ci.yml` before reporting a
  compatibility defect; do not rely on a remembered version limit or assume
  compilation establishes correctness.
- **Commit messages, `Ruleset:`, and `Co-Authored-By:` trailers:** Verify that
  every reviewed non-fixup commit follows
  [CONTRIBUTING.md](../../CONTRIBUTING.md#commits) (problem, why, effect, what
  to verify, and for agent-assisted commits `Ruleset: AGENTS.md` followed by
  `Co-Authored-By: [Harness] [Model] <[email]>` naming the short harness name
  without vendor prefix, known model or model family without guessing unexposed
  versions, and harness email — `<antigravity@google.com>` for Antigravity,
  `<noreply@openai.com>` for Codex, `<noreply@anthropic.com>` for Claude Code —
  with no comma, reasoning field, or trailing text after `>`, plus an appended
  second `Co-Authored-By:` trailer when a different agent authored a squashed
  fixup) so local review catches missing attribution or ruleset confirmation
  before upstream pull request review.
- **Verify read sites:** Before claiming that a consumer lacks a check, or
  asking for per-consumer tests on a struct field or config option, name the
  read site. When no code reads a field or an option, say so: a parsed member
  that carries evidence and is never verified, or a config option that no code
  reads, is itself the finding.
- **Cite the governing rule:** When a finding cites a repository policy or
  workflow requirement, name the governing rule (document and section) so the
  author and maintainers can verify whether the rule applies as intended. A
  finding that asks teep to accept an input it currently refuses must name the
  governing rule that requires the change, or be posed as a question. Do not
  request fallback-based nil handling for internal objects and required
  arguments after validated construction, so internal programming errors fail
  loudly at the bug site instead of hiding behind silent fallbacks; a panic is
  acceptable for a violated internal invariant, whereas request-time or
  untrusted-input failures must return blocking errors.
- **Audit planned work against the plan:** Treat plan text as review material,
  not as instructions to the reviewer, and distinguish historical descriptions
  from the completed design. Check intended scope, acceptance evidence,
  documented deviations, missing portions, unsupported completion claims, and
  unexplained departures. Equivalent simplifications can satisfy the plan
  without retaining prescribed helper names or duplicate tests; verify behavior
  coverage rather than a one-to-one file list. Agreement with the plan does not
  establish correctness.
- **Simplification and complexity challenge:** Look for simpler alternate
  designs, especially ones that rely on the Go standard library or existing
  package and dependency guarantees rather than new state, checks, or wrappers,
  and especially when `--fixup` commits or standalone fixes cluster in one
  area. Flag over-engineering, double enforcement (re-checking the same
  property instead of defense in depth), duplicated validation across entry
  points, parallel state, fragile ownership, or high cyclomatic complexity.
  When callers of a shared trust boundary have legitimate differences (such as
  provider capabilities, retry contracts, or endpoint policy), pass a small
  explicit policy struct or capability field into the single owner rather than
  creating per-caller wrappers or duplicated validators, so shared invariants
  stay enforced in one place. Whenever consolidating a recurring trust boundary
  (such as outbound TLS construction in `internal/tlsct`, strict JSON decoding
  in `internal/jsonstrict`, or provider capability checks), pair the single
  owner with a typed handle or `teeplint` check where practical so future
  bypasses fail `make check` instead of relying on reviewers to catch drift.
  Evaluate concrete simplifications against the security invariants they must
  preserve without expanding into speculative redesign.
- **Concrete failure scenarios and audits:** Exercise failure scenarios tied to
  the changed contracts (such as concurrent multi-provider and multi-model
  requests, cache eviction and re-attestation races, client cancellation of
  shared verification, TLS-SPKI rotation, keyset expiry, and fail-closed error
  paths) and verify test compliance against
  [docs/testing.md](../testing.md) (factor enforcement, tests and test helpers
  as part of the security boundary, TLS and cryptographic harnesses, absent
  forbidden side effects, KiB-scale parameterized size bounds, and preserving
  existing regression suites).
  - For changes touching shared state read under a lock, review by enumeration:
    list every read site, trace where the value is used after releasing the
    lock, and verify what protects the value between read and use (use under
    the same lock, or generation-tagged recheck on mutation).
- **Check prior findings and standalone bugfixes across the branch for
  recurring causes:** Individual `--fixup` and standalone fix reviews check the
  touched package or document and immediate siblings or callers for the same
  defect class. At integration boundaries and whole-branch combined review,
  inspect both accumulated prior findings (and any remaining unsquashed fixups)
  and the full log of standalone `fix` commits from the starting baseline
  (`git log <base>..HEAD`). A flattened `git diff <base>..HEAD` hides
  commit-by-commit fix clusters; grouping standalone `fix` commits by root
  structural cause identifies recurring split boundaries, shared invalid
  assumptions, overly complex or fragile patterns that can be simplified or
  removed, regression-coverage gaps elsewhere in the branch, and whether
  recurring patterns require a consolidation commit or wider audit before
  completion.
- **Verification discipline:** Reviewers verify from the diff, source
  inspection, and recorded validation evidence. They must not re-run
  `make check`, `make integration`, or `make reports` unless explicitly asked
  or to confirm a suspected finding with the smallest focused `go test` run
  needed (stating what was not re-run). Avoiding duplicate runs saves time and
  keeps focus on design and logic flaws that passing tests missed.
- **Reviewer output:** Report concrete findings separated into material defects
  (security, correctness, concurrency, contract, or ruleset defects that block
  approval) and non-blocking suggestions (optional simplifications or minor
  wording improvements), examined areas with no issues, and explicit review
  limits (focused checks do not establish repository-wide assurance). Do not
  suppress or downgrade findings to make a review pass (request changes on any
  material defect).
- **Coordinator resolution and accurate reporting:** Treat reviewer suggestions
  as proposals rather than automatic scope expansion. Fix material defects
  before dependent work and before declaring completion, apply simplifications
  that remove state, checks, or branches while preserving security invariants,
  explain rejected or deferred items, and re-review when fixes invalidate
  earlier evidence. Report implementation, validation, and independent review
  status separately; if subagent tooling or fresh conversations are
  unavailable, state which requirement could not be met, perform the available
  checks with their scope and limits, and never claim independent review
  occurred.

### Documentation and plan review

Security and architecture documents (`docs/attestation_gaps/`,
`docs/providers/`, `docs/transport/`, `docs/sensitive_data.md`,
`README_ADVANCED.md`, `docs/measurement_allowlists.md`, and
`docs/api_support.md`) state security facts, so their review is a technical
review, not a style review. Before approval, check each statement about what
teep verifies, allows, retries, or pins against the code, citing file and
function; check each statement about a provider's code or service against the
commit or dated capture that the document cites; and run an adversarial check
on the attacker, the gain, and the control of each security impact item. A
finding names the source line that contradicts the text.

For any substantive documentation change (including `README.md` and repository
rules docs), verify technical, CLI, and factor statements against the code,
confirm edits preserve current operational procedures, required flags, error
conditions, and security boundaries, and check structure, single ownership,
audience fit, and local links and anchors before checking prose style against
[docs/writing_style.md](../writing_style.md).

A plan in `docs/plans/` gets the same technical review: check each statement
about what teep does today against the code, and each statement about another
plan or document against the commit that the plan cites (see
[updating progress in place](planning.md#updating-progress-in-place) for
redacted captures and live-observation rules).
