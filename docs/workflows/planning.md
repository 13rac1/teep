# Planning Workflow

This document defines the lifecycle of implementation plans under `docs/plans/`.
Use it alongside [AGENTS.md](../../AGENTS.md) and
[the independent review workflow](review.md). Review isolation, reviewer briefs,
`--fixup` tracking, integration-boundary review, squashing mechanics, and
convergence limits live in [review.md](review.md).

Write a committed plan under `docs/plans/` when the user requests one, when
continuing an open plan, or when staged work spans multiple dependent phases
with distinct design decisions, commit boundaries, and review checkpoints.
Standalone non-trivial changes and substantive documentation updates use
[review.md](review.md#scope-isolation-and-briefs) directly without a plan file.
Trivial edits (typos, comment wording, or isolated minor test adjustments) need
neither a plan nor an independent review.

Follow [docs/writing_style.md](../writing_style.md) (and
[AGENTS.md](../../AGENTS.md#writing-style)).

## Create and commit the active plan

Before starting planned work, report the working branch, starting baseline SHA,
and plan path, then create or update the plan and commit it locally while
preserving unrelated workspace changes so design review and final combined
review share a fixed baseline of intended scope and invariants. If an
up-to-date plan is already committed, do not duplicate it. A complete plan must:

- State user intent, scope, current status, starting baseline SHA, preserved
  security invariants, owning documentation, and named deferrals, keeping
  observed facts separate from proposals and open assumptions. Write baseline
  facts in the present tense, planned work in the future tense, and avoid
  commit-relative wording so plan text stays readable across rebases and merges.
  Cite pinned `go.mod` revisions or dated captures when relying on external
  behavior.
- Justify any new state transition, cache, configuration option, limit, or
  abstraction against a concrete requirement to avoid carrying unused
  complexity; do not build a framework for hypothetical future integrations.
- List missing coverage, unresolved decisions (`Point of discussion`), and any
  action outside current task authorization (such as promoting a factor from
  `allow_fail` to enforced, running live API-key tests, changing dependencies,
  or pushing and merging).
- Check active and deferred plans under `docs/plans/` for shared-interface
  conflicts and reconcile them before editing shared packages so superseded
  names, schemas, or contracts are not reintroduced.
- Define ordered phase commit boundaries with stable identifiers, coherent
  behavior, callers to update, and acceptance checks (`make check`, and
  `make integration` or `make reports` where required). Pair each phase with its
  unit tests and owning documentation updates. Keep each phase a self-contained,
  testable, reviewable unit rather than splitting phases merely to inflate
  commit or review counts.
- Name the review checkpoints: pre-implementation design review, intermediate
  integration boundaries at major architecture or trust-boundary shifts (for
  large multi-phase plans), and the final integration and combined review. State
  each boundary's phase scope, required evidence, and exit criteria.
- Identify the owning documentation files per
  [the owning document map](../writing_style.md#owning-document-map) that will
  hold enduring rules and contracts, and include completed-plan cleanup in the
  final acceptance criteria. For shared cross-provider plans, place shared
  protocol, transport, E2EE, allowlist, or gap contracts once in their shared
  owning document (`docs/transport/`, `docs/api_support.md`,
  `docs/sensitive_data.md`, `docs/attestation_gaps/`,
  `docs/measurement_allowlists.md`, or a dedicated `docs/<subsystem>/`
  directory such as `docs/cache/`) and have per-provider guides under
  `docs/providers/` link to them rather than duplicating them.
- Include an `## Agent handoff protocol` section with a
  `### Execution checkpoints` subsection near the top of the plan so a fresh
  independent agent can resume work without prior conversation history.

Run an independent design review before substantive implementation per
[review.md](review.md#scope-isolation-and-briefs). Resolve material findings
before building on those decisions; commit the revised plan and re-run
pre-implementation design review only when revisions change phase architecture,
trust-boundary ownership, or security and transport invariants (subject to the
[3-review-round escalation limit](review.md#convergence-limits-and-combined-diff-exceptions)).
For localized factual corrections to a reviewed plan (such as pinned provider
commits, exact field names, test filters, or tighter test bounds), commit the
plan update without another pre-implementation design-review round because they
do not alter architectural decisions; verify them during phase implementation
review.

## Agent handoff and progress updates

Assume any execution turn can stop mid-plan. Structure every active plan so an
incoming agent can determine the exact state from Git and the plan file alone,
without reading prior transcripts or repeating finished work.

### Required handoff structure

Place `## Agent handoff protocol` directly after the opening objective and
status block, using two parts:

1. **Resume steps (under `## Agent handoff protocol`):**
   - List the exact read-only commands an incoming agent runs first to reconcile
     the checkout with the plan (for example, `git status` and `git log`).
   - State the rule for skipping items already marked `Done` whose recorded
     commits and evidence match the checkout.
   - List the exact build, test, and verification commands (`make check`,
     focused `go test -race` commands, `make integration`, `make reports`, and
     required environment variables) so the incoming agent does not rediscover
     flags or paths.
2. **Checkpoint table (under `### Execution checkpoints`):**
   - Maintain one canonical Markdown table covering every phase, integration
     boundary, planned pause, and cleanup step in execution order. Include
     columns for `Phase or item`, `Target`, `Commit or ref`, `Validation`,
     `Review`, and `Status`.
   - Restrict `Status` to four values: `Pending`, `In progress`, `Blocked`, or
     `Done`. Never mark an item `Done` until its required validation and review
     checkpoints have passed, so an incoming agent resuming from the table does
     not skip unverified work. When an item is `Blocked`, keep `Status` set to
     `Blocked` and record the one-line blocker under
     `#### Open findings and next action`.
   - Include a short `#### Open findings and next action` bullet list directly
     below the table whenever a mid-phase next step, active blocker, or
     unresolved review finding exists.

### Updating progress in place

Keep plan updates uniform across agents so plans do not grow into chronological
logs, create commit noise, or conflict during boundary squashes:

- **Edit checkpoints in place:** Update the matching row in
  `### Execution checkpoints` with the commit SHA, validation outcome, review
  status, and `Status` value instead of appending dated status paragraphs or
  command narratives.
- **Prune resolved items:** Remove fixed blockers, resolved review findings, and
  superseded next actions from `#### Open findings and next action` once
  verified. Keep concise review dispositions, root causes, and post-squash
  commit references (or provisional reviewed SHAs and fixup SHAs during a
  mid-boundary pause or handoff, refreshed in place after the boundary squash)
  in the checkpoint row or a short review summary section; pre-squash boundary
  reviewers receive the current boundary's provisional commits, unsquashed
  fixups, and prior findings via the reviewer brief and Git history.
- **Keep temporary logs and secrets out of Git; allow supporting plan material:**
  Do not commit verbose test logs, scratch outputs, or unredacted provider
  responses so large logs and unredacted captures never bloat history or leak
  secrets. Record only a brief outcome summary and any local path in the
  checkpoint row. Plan pull requests may include redacted supporting evidence
  (such as captures or fixtures), documentation corrections, and other non-code
  material that supports the plan so current provider behavior can be cited and
  verified. Redaction removes API keys, account identifiers, and inference
  content while leaving attestation evidence and signed bytes intact so `teep`
  can verify the capture. A live observation without a committed capture states
  its date and when its capture will be added; a review notes it as unverified
  until the capture is committed. Unavailable checks (such as `make integration`
  or `make reports` without API keys) count as missing coverage, never passes.
- **Keep plan history accurate until cleanup:**
  - Later edits to reviewed work invalidate prior review evidence; reopen
    matching checkpoint rows and revalidate invalidated checks.
  - Retain implemented steps, identifiers, intended behavior, and acceptance
    criteria instead of deleting completed steps during execution.
  - Mark superseded decisions and their rationale rather than silently rewriting
    original intent.
  - Update maintained guides alongside the implementation they describe; plan
    notes never replace maintained documentation.
- **Batch checkpoint commits around integration boundaries:** Never include
  checkpoint updates in `--fixup` commits (so checkpoint progress is not
  silently folded into an unrelated code commit when squashing), and avoid
  recording provisional phase SHAs in later phase commits before a boundary
  squash (autosquash rewrites those SHAs and can conflict on `docs/plans/*.md`). Record the final squashed
  phase SHAs and boundary review outcome **after** the boundary squash
  completes — either in the first phase commit of the next group or in a
  standalone checkpoint commit after the final boundary. When pausing
  mid-boundary or handing off before a squash, record the provisional reviewed
  SHAs, fixup SHAs, validation evidence, and prior dispositions in a standalone
  checkpoint commit so the next agent inherits committed progress, then refresh
  rewritten SHAs in place after the boundary squash. Clean, coherent
  implementation commits keep history reviewable and bisectable; keep distinct
  plan creation, pause or handoff checkpoint, and cleanup commits intact on the
  branch (never squash away plan commits) so Git history preserves the plan and
  review record.

### Planned pauses and multi-stage transitions

When a plan pauses for separate intervening work:

- **Before pausing:** Update the opening status block, completed checkpoint
  rows, and `#### Open findings and next action` in place. Keep verification
  commands and later-phase instructions intact.
- **During intervening work:** Limit edits in the paused plan to updating the
  opening status block, marking any pause row `Done`, and recording follow-up
  fixes or the next resume action under `#### Open findings and next action`.
- **On resume:** Update the opening status block and mark the resumed phase
  `In progress`. Reset `Validation`, `Review`, and `Status` to `Pending` for
  rows invalidated by the new baseline while leaving valid earlier rows `Done`.

## Implement phases and pass integration boundaries

Execute phases in order using [review.md](review.md):

1. **Validate and commit each phase:** Commit each phase with its unit tests
   (following [docs/testing.md](../testing.md)) and owning documentation
   updates after `make check` passes (or link checks and `git diff --check` for
   doc-only changes), and run an independent per-commit review on the exact
   phase SHA.
2. **Track fixes cleanly:** Use
   [per-commit and fixup tracking](review.md#per-commit-and-fixup-tracking) to
   separate series-introduced defects (`--fixup`) from standalone bug fixes,
   pre-existing bugs, and significant unrelated rule violations, keeping
   `--fixup` commits unsquashed until the next integration boundary.
3. **Pass each integration boundary:** At each named intermediate or final
   integration boundary, run the pre-squash boundary review, local boundary
   squash, and post-squash review per
   [integration boundaries and simplification](review.md#integration-boundaries-and-simplification)
   and
   [local-branch squashing and post-squash review](review.md#local-branch-squashing-and-post-squash-review).
4. **Update checkpoints after squash:** Once the boundary converges and any
   boundary squash finishes, record the final phase SHAs and boundary outcome
   in `### Execution checkpoints`. Do not start dependent phases on unresolved
   material findings, and apply the
   [3-review-round escalation limit](review.md#convergence-limits-and-combined-diff-exceptions).

Every independent review verifies `AGENTS.md` compliance and inspects freely
for any other defects or simplifications per
[review.md](review.md#scope-isolation-and-briefs); add targeted risk areas to
reviewer briefs without restricting review scope. Keep plan-review boundaries
clear: new hardening must address a concrete threat within the agreed trust
model, treat reviewer suggestions as proposals per
[review.md](review.md#review-method-and-findings), and respect the task and
delegation permission limits in [AGENTS.md](../../AGENTS.md#git-workflow).

## Whole-changeset review before plan removal

Keep the committed plan intact through the final integration boundary and any
user review rounds. After the final integration boundary converges and required
plan-completion validation (`make check`, `make integration`, and `make reports`
when required) succeeds, run a whole-changeset review loop before deleting the
plan unless the
[unchanged single-boundary diff exception](review.md#convergence-limits-and-combined-diff-exceptions)
applies:

1. Have a fresh independent reviewer inspect the **net combined diff from the
   starting baseline (`git diff <base>..HEAD`) as one unit**, along with the
   summary of prior findings across phases and an **independent bugfix
   consolidation pass** over all standalone `fix` commits in
   `git log <base>..HEAD` (per
   [integration boundaries and simplification](review.md#integration-boundaries-and-simplification)
   and [review method and findings](review.md#review-method-and-findings)),
   verifying the plan's acceptance criteria, unchanged security boundaries,
   cross-phase defects, recurring structural causes across both fixups and
   standalone bugfixes, and maintained guides for factual accuracy, consistency
   with dependent plans, and [writing style](../writing_style.md) compliance.
2. Evaluate findings and documentation issues against authorized scope and
   preserved security invariants.
3. Resolve material defects (and at most one optional late-stage
   simplification) per the
   [post-convergence defect rule](review.md#local-branch-squashing-and-post-squash-review),
   refreshing any rewritten `Commit or ref` SHAs in `### Execution checkpoints`,
   and repeat step 1 with a fresh reviewer over the updated net diff until a
   clean pass finds zero remaining material defects (subject to the
   [3-review-round escalation limit](review.md#convergence-limits-and-combined-diff-exceptions)).

Do not remove a plan while required validation, review, or user review rounds
remain pending, because reviewers and users still need the committed plan to
audit the implementation against original acceptance criteria and documented
deviations.

## Complete the plan and clean up

Once the whole-changeset review loop and user review rounds pass cleanly, remove
the completed plan on the same working branch:

1. **Ensure owning documentation is complete:** Verify that all enduring rules,
   trust boundaries, attestation guarantees, configuration options, and
   limitations live in their owning maintained documents per
   [the owning document map](../writing_style.md#owning-document-map), verified
   against the code and compliant with [writing style](../writing_style.md),
   without execution chronology or retired phase or checkpoint codes.
2. **Separate unfinished work:** Move any genuinely deferred work into a focused
   active or deferred plan with a concrete next action and acceptance criteria.
   Deferring a finding never waives a security requirement or acceptance check.
   Do not create extra plans or guides for incidental ideas.
3. **Delete the completed plan:** Remove the completed plan file from
   `docs/plans/` (Git history preserves it; do not create a completed-plan
   archive), update inbound links and dependent plans to point to the owning
   documentation, verify local links and `git diff --check`, and commit the
   cleanup on the same working branch (do not squash away plan commits or build
   a separate plan-free branch unless explicitly requested).
4. **Review the final plan-free branch:** Run a fresh independent review over
   the cleanup commit and the final plan-free combined diff
   (`git diff <base>..HEAD`). If material defects emerge, resolve them per the
   [post-convergence defect rule](review.md#local-branch-squashing-and-post-squash-review)
   until clean (subject to the
   [3-review-round escalation limit](review.md#convergence-limits-and-combined-diff-exceptions)).

## Report state at handoff

Before handing off completed or paused work (for an active plan, verify first
that the opening status block, `### Execution checkpoints`, and
`#### Open findings and next action` match the checkout), keep the summary
proportional to the task and report:

- What changed.
- Working branch, baseline SHA, and reviewed HEAD SHA (or uncommitted snapshot).
- Plan status and whether completed-plan cleanup is finished (for planned work).
- Validation commands run, their results, and any omitted checks or limits.
- Independent reviews performed (including any targeted focus areas provided)
  and any unavailable reviews.
- Outstanding findings, blockers, material limitations, or next steps.

Distinguish implementation completion, validation completion, independent review
completion, and permission to push, merge, change dependencies, promote a factor
from `allow_fail` to enforced, or run live API-key tests.
