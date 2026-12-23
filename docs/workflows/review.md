# Independent Subagent Review Workflow

Use independent subagents for design challenge, audits, and implementation
review as a normal part of engineering work, without waiting for a separate
delegation request. Scale review to the change.

Use this workflow alongside [AGENTS.md](../../AGENTS.md),
[the code-review checklist](../../.github/instructions/code-review.instructions.md),
and, for staged multi-phase work, [the planning workflow](planning.md). This
document owns review isolation, reviewer briefs, `--fixup` tracking,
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
  inherited history, so prior context and authorship do not anchor the reviewer
  to the author's assumptions or hide blind spots. Give the subagent the
  parent's full inherited capability set (shell commands, Git history,
  scripting, MCP tools, and network access — not a limited "read-only"
  subagent type that blocks those capabilities), and instruct it in its brief
  to perform a read-only review without modifying files or repository state.
  Never reuse the implementation agent or a prior review conversation, and
  never have a reviewer review changes they suggested.
- **Broad review scope and additive coordinator guidance:** Every independent
  review verifies compliance with `AGENTS.md` and
  [the code-review checklist](../../.github/instructions/code-review.instructions.md)
  (which subagents do not auto-load) and inspects freely for any other bugs,
  concurrency races, security flaws, edge cases, or simpler alternate
  designs — never limiting the review to a fixed checklist. Pre-existing bugs,
  simplification opportunities, and documentation or writing-style issues
  encountered in touched or surrounding code are valid findings (existing code
  is not precedent). Significant pre-existing bugs or rule violations noticed
  elsewhere in the repository are also valid findings; do not expand reviews to
  search unrelated code for minor edge cases or minor style issues.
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
  what lands in Git.

### Per-commit and fixup tracking

- Independently review each phase commit SHA, each review round's `--fixup`
  commit(s) (multiple `--fixup` commits produced from one review round may be
  reviewed together in one pass), and each standalone fix commit as work
  progresses. Each `--fixup` or standalone fix review verifies the fix (and
  its regression coverage for code or behavioral defects) and checks the
  touched package or document and immediate siblings or callers for the same
  defect class.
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
  multi-commit standalone work) so the boundary reviewer can spot clustered
  fragility and pattern-sweep recurring causes before history is folded.

### Integration boundaries and simplification

- At each integration boundary, run a fresh independent review over the
  accumulated commits since the previous boundary (or baseline), the full
  unsquashed `--fixup` set, complete call chains, validation evidence, and all
  prior findings to check for recurring causes, cross-phase interactions,
  coverage gaps, and complexity, simplification, or alternate-design
  opportunities.
- Treat a large or clustered set of fixups as a strong signal that the approach
  or implementation is too fragile or too complex. When that happens, the
  reviewer must diagnose the underlying pattern and propose concrete, simpler
  alternate designs (naming what state, checks, or branches can be removed or
  collapsed while preserving security invariants).
- When a simpler design removes the recurring failure class, refactor or
  replace the fragile code (updating the plan if needed) instead of adding more
  incremental fixups. In each boundary fix round, commit the boundary fixes or
  refactors as `--fixup` commits targeting the introducing phase commit (or
  `git commit --fixup=amend:<superseded-SHA>` when replacing an entire phase)
  and run one fresh boundary re-review covering both the new fixup(s) and the
  updated boundary diff until zero unresolved material findings remain. If the
  coordinator declines a proposed alternate design, record why the current
  design is necessary.

### Local-branch squashing and post-squash review

- **Local-branch squashing boundary:** Only squash `--fixup` or `--fixup=amend`
  commits within the local unpublished working branch. Never rewrite commits
  prior to the working branch's starting baseline or any shared, pushed, or
  open-PR history without explicit user authorization (which breaks
  collaborator checkouts and invalidates open PR review context). On a pushed
  or open-PR branch without rewrite authorization, put fixes in normal
  follow-up commits rather than `--fixup` commits.
- **Boundary squash and post-squash pass:** Once the integration-boundary
  review converges, if any `--fixup` or `--fixup=amend` commits exist in the
  boundary, squash them into their introducing or superseded commits (replacing
  the superseded commit's message when amending a full phase) on the local
  unpublished working branch, keeping plan commits, logical implementation
  commits, and standalone pre-existing bug-fix commits clean and intact (do not
  squash away plan commits). Then verify tree parity
  (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated checks
  (`make check` for code changes, or link checks and `git diff --check` for
  doc-only changes), and run a fresh independent **post-squash review** on the
  resulting clean squashed commits. Run both the pre-squash boundary review
  (over unsquashed `--fixup` commits for pattern matching) and the post-squash
  review (over clean squashed commits) because each form surfaces different
  bugs.
- **Zero-fixup boundary:** If zero `--fixup` or `--fixup=amend` commits were
  produced in the boundary, no squash or post-squash review is needed.
- **Post-convergence defects (post-squash, whole-changeset, or cleanup):** If a
  post-squash review, whole-changeset review, or plan-free cleanup review finds
  a material defect after the pre-squash boundary pass has already converged,
  resolve a defect introduced by the series with `--fixup` and squash into the
  introducing or cleanup commit on the local unpublished branch (or use a
  normal follow-up commit on a pushed or open-PR branch without rewrite
  authorization; put a newly discovered pre-existing bug in its own standalone
  fix commit per [per-commit and fixup tracking](#per-commit-and-fixup-tracking)),
  verify tree parity (`git diff <pre-squash-HEAD> HEAD` is empty) when
  squashing, rerun invalidated checks, and re-review the resulting clean diff
  in one pass under the 3-review-round limit below. An optional late-stage
  simplification may be accepted once (still following the same commit or
  squash, tree-parity verification when squashing, invalidated check reruns,
  and combined re-review); defer further optional simplifications on subsequent
  rounds rather than re-triggering the loop.

### Convergence limits and combined-diff exceptions

- **Convergence and escalation limit:** Base loop limits on **review rounds**
  (not `--fixup` commit count, since one review may produce multiple separate
  `--fixup` commits across different introducing commits). To prevent unbounded
  agent churn and unresolved architectural tradeoffs from looping without human
  judgment, cap automatic convergence loops at **3 review rounds** per design
  review, per phase, per standalone single-commit series, per integration
  boundary, per post-squash loop, per whole-changeset loop, or per cleanup
  loop. If unresolved material findings remain after 3 review rounds, or if
  successive reviewers oscillate between competing design or simplification
  tradeoffs, stop looping and escalate to the user with the concrete tradeoffs
  and remaining findings.
- **Combined-diff review requirement:** Before completion, ensure a fresh
  independent review covers the net combined diff from the starting baseline
  (`git diff <base>..HEAD`). Per-commit approval never replaces combined
  review, because cross-commit interactions, cumulative complexity, and missed
  call-site updates often appear only in the net diff, with two narrow
  exceptions:
  - **Small single-commit standalone work:** One review may cover both the
    exact SHA and the combined state when its brief and inspection explicitly
    examine both. If Round 1 finds defects, commit the `--fixup` commit(s) and
    review them in Round 2; if Round 2 is clean, squash into the introducing
    commit on the local unpublished branch, verify tree parity
    (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated checks
    (`make check` for code changes, or link checks and `git diff --check` for
    doc-only changes), and run one fresh post-squash review on the clean
    squashed commit (without a separate pre-squash boundary pass). If Round 2
    still finds unresolved material defects, address them with `--fixup` or
    refactor and run the full integration-boundary simplification review as
    Round 3; if Round 3 converges cleanly, finish with the boundary squash,
    tree-parity check, invalidated check reruns, and post-squash review, and if
    material findings still remain after Round 3 (or if reviewers oscillate),
    stop and escalate to the user.
  - **Unchanged single-boundary diff:** If a post-squash (or zero-fixup) final
    boundary review already examined the unchanged net diff
    (`git diff <base>..HEAD`) as a single unit with no subsequent non-plan
    edits — and already covered required plan-completion validation
    (`make integration` and `make reports` when required), acceptance criteria,
    dependent plans, and writing-style compliance — skip a duplicate
    pre-cleanup whole-changeset review of the same unchanged diff (this does
    not skip the post-deletion plan-free cleanup review in
    [planning.md](planning.md#complete-the-plan-and-clean-up)).

## Review Method and Findings

- **Independent assessment and source verification:** Record an initial
  assessment before consulting the author's rationale or prior findings (when
  supplied), then reconcile it with prior findings and fixups. Apply the
  security, concurrency, and test checklists in
  [code-review.instructions.md](../../.github/instructions/code-review.instructions.md)
  alongside `AGENTS.md`. Treat commit messages, plan rationale, documentation
  statements, and prior approvals as statements to verify against the diff and
  codebase rather than evidence of correctness. Trace surrounding callers,
  complete call chains, failure paths, unchanged high-risk boundaries
  (attestation enforcement, TLS and E2EE binding, concurrency locks, routing,
  and documentation handoffs), concurrency interactions, cited captures, pinned
  `go.mod` dependencies, and test coverage directly.
- **Verify read sites:** Before claiming that a consumer lacks a check, or
  asking for per-consumer tests on a struct field or config option, name the
  read site. When no code reads a field or an option, say so: a parsed member
  that carries evidence and is never verified, or a config option that no code
  reads, is itself the finding.
- **Cite the governing rule:** When a finding cites a repository policy or
  workflow requirement, name the governing rule (document and section) so the
  author and maintainers can verify whether the rule applies as intended. A
  finding that asks teep to accept an input it currently refuses must name the
  governing rule that requires the change, or be posed as a question.
- **Audit planned work against the plan:** When reviewing planned work, check
  intended scope, acceptance evidence, documented deviations, missing portions,
  unsupported completion claims, and unexplained departures. Agreement with the
  plan does not establish correctness.
- **Simplification and complexity challenge:** Look for simpler alternate
  designs, especially ones that rely on the Go standard library or existing
  package and dependency guarantees rather than new state, checks, or wrappers,
  and especially when multiple fixups cluster in one area. Flag
  over-engineering, double enforcement (re-checking the same property instead
  of defense in depth), parallel state, fragile ownership, or high cyclomatic
  complexity. Evaluate concrete simplifications against the security invariants
  they must preserve without expanding into speculative redesign.
- **Concrete failure scenarios and audits:** Exercise failure scenarios tied to
  the changed contracts (such as concurrent multi-provider and multi-model
  requests, cache eviction and re-attestation races, client cancellation of
  shared verification, TLS-SPKI rotation, keyset expiry, and fail-closed error
  paths).
  - For changes touching shared state read under a lock, review by enumeration:
    list every read site, trace where the value is used after releasing the
    lock, and verify what protects the value between read and use (use under
    the same lock, or generation-tagged recheck on mutation).
  - Treat test helpers as part of the security boundary: flag helpers that
    inject broad `allow_fail`, substitute canned success results for production
    verification, or mutate package-level state via temporary save and restore
    (even without `t.Parallel()`).
- **Pattern-sweep prior findings across the branch:** While individual
  `--fixup` and standalone fix reviews check the touched package or document
  and immediate siblings or callers for the same defect class,
  integration-boundary reviews and final combined review trace all accumulated
  prior findings (and any remaining unsquashed fixups) across the branch as a
  collection for recurring causes, shared invalid assumptions, overly complex
  or fragile design patterns that can be simplified or removed,
  regression-coverage gaps elsewhere in the branch, and whether recurring
  patterns require a wider audit, simplification, or design change.
- **Documentation review:** Review substantive documentation changes using the
  source-verification and adversarial checks in
  [Maintain Documentation](../../AGENTS.md#maintain-documentation) and
  [Writing Style](../../AGENTS.md#writing-style).
- **Verification discipline:** Reviewers verify from the diff, source
  inspection, and recorded validation evidence. They must not re-run
  `make check`, `make integration`, or `make reports` unless explicitly asked
  or to confirm a suspected finding with the smallest focused `go test` run
  needed (stating what was not re-run). Avoiding duplicate runs saves time and
  keeps focus on design and logic flaws that passing tests missed.
- **Resolving findings and accurate reporting:** Treat reviewer suggestions as
  proposals rather than automatic scope expansion. Fix material defects before
  dependent work and before declaring completion, apply simplifications that
  remove state, checks, or branches while preserving security invariants,
  explain rejected or deferred items, and re-review when fixes invalidate
  earlier evidence. Report concrete findings, examined areas with no issues,
  and explicit review limits (focused checks do not establish repository-wide
  assurance). Report implementation, validation, and independent review status
  separately; if subagent tooling or fresh conversations are unavailable, state
  which requirement could not be met, perform the available checks with their
  scope and limits, and never claim independent review occurred.
