# Independent Subagent Review Workflow

Use independent subagents for design challenge, audits, and implementation
review as a normal part of engineering work, without waiting for a separate
delegation request. Scale review to the change.

Use this workflow alongside [AGENTS.md](../../AGENTS.md) and, for staged
multi-phase work, [the planning workflow](planning.md). This document owns
review isolation, reviewer briefs, `--fixup` and integration-boundary review
mechanics, and review methods; `planning.md` links here rather than duplicating
these rules.

## Independent Subagent Review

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
  inherited history. Give the subagent the parent's full inherited capability
  set (shell commands, Git history, scripting, MCP tools, and network/web
  access — not a limited "read-only" subagent type that blocks those
  capabilities), and instruct it in its brief to perform a read-only review
  without modifying files or repository state. Never reuse the implementation
  agent or a prior review conversation, and never have a reviewer review
  changes they suggested.
- **Broad review scope and additive coordinator guidance:** Every independent
  review verifies compliance with `AGENTS.md` rules and inspects freely for
  any other bugs, concurrency races, security flaws, edge cases, or simpler
  alternate designs — never limiting the review to a fixed checklist.
  Coordinators are encouraged to add targeted review questions, risk areas, or
  audit angles to the brief as additional focus areas, without restricting what
  the reviewer may examine or report.
- **Coordinator responsibilities and self-contained briefs:** The coordinating
  agent integrates findings, parallelizes independent analysis where useful,
  assigns clear file ownership for delegated edits, avoids fixed reviewer
  counts or duplicate checks without a concrete reason, and owns completion.
  Keep reviewer briefs factual rather than persuasive: supply user intent,
  scope, starting baseline SHA, exact reviewed commit SHA or uncommitted
  snapshot (including new files), preserved security invariants, owning
  documentation, validation evidence, and known gaps, with access to the
  checkout and Git history. Include prior findings when the review needs them
  (such as fixup reviews and integration-boundary checks for recurring causes),
  and omit them when requesting an independent pass without prior findings.
- **Uncommitted snapshots:** When reviewing an uncommitted snapshot, identify
  the base SHA, exact diff, and contents of new files. Correct findings in the
  uncommitted patch, then independently review the resulting commit SHA once
  committed; an uncommitted review does not replace reviewing the committed SHA.
- **Exact SHAs, fixups, integration boundaries, and squashing:**
  - Independently review each phase commit SHA, each review round's `--fixup`
    commit(s) (multiple `--fixup` commits produced from one review round may be
    reviewed together in one pass), and each standalone fix commit as work
    progresses.
  - Address review findings for defects introduced by commits in the current
    series with `git commit --fixup=<introducing-SHA>`, including a regression
    test that fails without the fix. Keep pre-existing bugs discovered during
    other work in standalone fix commits named as fixes in the subject, with
    regression tests.
  - Keep `--fixup` commits unsquashed until the next **integration boundary**
    (a named intermediate integration boundary in a large multi-phase plan, the
    final integration boundary in a smaller plan, or before final handoff for
    multi-commit standalone work).
  - At the integration boundary, run a fresh independent review over the
    accumulated commits since the previous boundary (or baseline), the full
    unsquashed `--fixup` set, complete call chains, and all prior findings to
    check for recurring causes, cross-phase interactions, coverage gaps, and
    complexity, simplification, or alternate-design opportunities.
    - Treat a large or clustered set of fixups as a strong signal that the
      approach or implementation is too fragile or too complex. When that
      happens, the reviewer must diagnose the underlying pattern and propose
      concrete, simpler alternate designs (naming what state, checks, or
      branches can be removed or collapsed while preserving security
      invariants).
    - When a simpler design removes the recurring failure class, refactor or
      replace the fragile code (updating the plan if needed) instead of adding
      more incremental fixups. In each boundary fix round, commit the boundary
      fixes or refactors as `--fixup` commits targeting the introducing phase
      commit (or as a replacement commit if replacing an entire phase) and run
      one fresh boundary re-review covering both the new fixup(s) and the
      updated boundary diff until zero unresolved material findings remain. If
      the coordinator declines a proposed alternate design, record why the
      current design is necessary.
  - Once the integration-boundary review converges, if any `--fixup` commits
    exist in the boundary, squash them into their introducing commits (keeping
    logical implementation commits and standalone pre-existing bug-fix commits
    clean and intact), verify tree parity
    (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated checks
    (`make check`), and run a fresh independent **post-squash review** on the
    resulting squashed commits. If a post-squash review finds a material
    defect, resolve it with `--fixup` and squashing under the boundary's
    3-review-round limit below. If zero `--fixup` commits were produced in the
    boundary, no squash or post-squash review is needed.
  - **Convergence and escalation limit:** Base loop limits on **review rounds**
    (not `--fixup` commit count, since one review may produce multiple separate
    `--fixup` commits across different introducing commits). Cap automatic
    convergence loops at **3 review rounds** per design review, per phase, per
    integration boundary, per whole-changeset loop, or per cleanup loop. If
    unresolved material findings remain after 3 review rounds, or if successive
    reviewers oscillate between competing design or simplification tradeoffs,
    stop looping and escalate to the user with the concrete tradeoffs and
    remaining findings.
  - Before completion, ensure a fresh independent review covers the net
    combined diff from the starting baseline (`git diff <base>..HEAD`).
    Per-commit approval never replaces combined review, with two narrow
    exceptions:
    - For small single-commit standalone work, one review may cover both the
      exact SHA and the combined state when its brief and inspection explicitly
      examine both. If that review finds defects (resolved within 1–2 review
      rounds), commit the `--fixup` commit(s), review the fixup(s), squash into
      the introducing commit, verify tree parity
      (`git diff <pre-squash-HEAD> HEAD` is empty) and `make check`, and run
      one fresh review on the clean squashed commit (without a separate
      pre-squash boundary pass). If defects persist into a 3rd review round,
      run the full integration-boundary simplification review above.
    - If a post-squash (or zero-fixup) final boundary review already examined
      the unchanged net diff (`git diff <base>..HEAD`) as a single unit with no
      subsequent non-plan edits, skip a duplicate pre-cleanup whole-changeset
      review of the same unchanged diff (this does not skip the post-deletion
      plan-free cleanup review in [planning.md](planning.md)).

## Review Method and Findings

- **Verify claims against the diff and source:** Treat commit messages, plan
  rationale, documentation statements, and prior approvals as claims to verify
  against the diff and codebase rather than evidence of correctness. Trace
  surrounding callers, complete call chains, failure paths, concurrency
  interactions, cited captures, and test coverage directly. Before claiming
  that a consumer lacks a check, or asking for per-consumer tests on a struct
  field or config option, name the read site. When no code reads a field or an
  option, say so: a parsed member that carries evidence and is never verified,
  or a config option that no code reads, is itself the finding. When a finding
  cites a repository policy or workflow requirement, name the governing rule
  (document and section) so the author and maintainers can verify whether the
  rule applies as intended. A finding that asks teep to accept an input it
  currently refuses must name the governing rule that requires the change, or
  be posed as a question.
- **Audit planned work against the plan:** When reviewing planned work, check
  intended scope, acceptance evidence, documented deviations, missing portions,
  unsupported completion claims, and unexplained departures. Agreement with the
  plan does not establish correctness.
- **Simplification and complexity challenge:** Look for simpler alternate
  designs, especially when multiple fixups cluster in one area. Flag
  over-engineering, double enforcement (re-checking the same property instead
  of defense in depth), parallel state, fragile ownership, or high cyclomatic
  complexity. Evaluate concrete simplifications against the security invariants
  they must preserve without expanding into speculative redesign.
- **Concrete failure scenarios and audits:** Assign distinct audit questions
  and have each auditor flag scope or method gaps. Exercise failure scenarios
  tied to the changed contracts (such as concurrent multi-provider and
  multi-model requests, cache eviction and re-attestation races, client
  cancellation of shared verification, TLS/SPKI rotation, keyset expiry, and
  fail-closed error paths).
  - For changes touching shared state read under a lock, review by enumeration:
    list every read site, trace where the value is used after releasing the
    lock, and verify what protects the value between read and use (use under
    the same lock, or generation-tagged recheck on mutation).
  - Treat test helpers as part of the security boundary: flag helpers that
    inject broad `allow_fail`, substitute canned success results for production
    verification, or mutate package-level state via `save/restore` (even
    without `t.Parallel()`).
- **Check prior findings across the branch for recurring causes:** During
  integration-boundary reviews and final combined review, trace all prior
  findings and fixups through surrounding code for recurring causes, shared
  invalid assumptions, overly complex or fragile design patterns that can be
  simplified or removed, and regression-coverage gaps elsewhere in the branch.
- **Documentation review:** Review substantive documentation changes using the
  source-verification and adversarial checks in
  [Maintain Documentation](../../AGENTS.md#maintain-documentation) and
  [Writing Style](../../AGENTS.md#writing-style).
- **Verification discipline:** Reviewers verify from the diff, source
  inspection, and recorded validation evidence. They must not re-run
  `make check`, `make integration`, or `make reports` unless explicitly asked
  or to confirm a suspected finding with the smallest focused `go test` run
  needed (stating what was not re-run).
- **Resolving findings and accurate reporting:** Treat reviewer suggestions as
  proposals rather than automatic scope expansion. Fix material defects before
  dependent work and before declaring completion, apply simplifications that
  remove state, checks, or branches while preserving security invariants,
  explain rejected or deferred items, and re-review when fixes invalidate
  earlier evidence. Report concrete findings, examined areas with no issues,
  and explicit review limits (focused checks do not establish repository-wide
  assurance). Report implementation, validation, and independent review status
  separately; if subagent tooling or fresh conversations are unavailable,
  disclose the gap and never claim independent review occurred.
