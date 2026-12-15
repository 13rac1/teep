# Planning Workflow

This document defines the lifecycle of implementation plans under `docs/plans/`.
Use it alongside [AGENTS.md](../../AGENTS.md) and
[the independent review workflow](review.md). Review isolation, reviewer briefs,
`--fixup` tracking, integration-boundary review, and squashing mechanics live
in [review.md](review.md).

Write a committed plan under `docs/plans/` when the user requests one, when
continuing an open plan, or when staged work spans multiple dependent phases
with distinct design decisions, commit boundaries, and review checkpoints.
Standalone non-trivial changes and substantive documentation updates use
[review.md](review.md) directly without a plan file. Trivial edits (typos,
comment wording, or isolated minor test adjustments) need neither a plan nor an
independent review.

Follow [review.md](review.md) and [Writing Style](../../AGENTS.md#writing-style)
in `AGENTS.md`.

## Create and commit the active plan

Before starting planned work, report the working branch, starting baseline SHA,
and plan path, then commit the plan while preserving unrelated workspace
changes. A complete plan must:

- State user intent, scope, current status, starting baseline SHA, preserved
  security invariants, and owning documentation, distinguishing current behavior
  from proposed behavior.
- Check active plans under `docs/plans/` for shared-interface conflicts and
  reconcile them before editing shared packages.
- Define ordered phase commit boundaries with stable identifiers, coherent
  behavior, affected callers, and acceptance checks (`make check`, and
  `make integration` or `make reports` where required). Pair each phase with its
  unit tests and owning documentation updates.
- Name the review checkpoints: pre-implementation design review, intermediate
  integration boundaries at major architecture or trust-boundary shifts (for
  large multi-phase plans), and the final integration and combined review. State
  each boundary's phase scope, required evidence, and exit criteria.
- Identify the owning documentation files (`README.md`, `README_ADVANCED.md`,
  `docs/api_support.md`, `docs/transport/`, `docs/providers/`,
  `docs/measurement_allowlists.md`, `docs/attestation_gaps/`, and `AGENTS.md` or
  `.github/instructions/`) that will hold enduring rules and contracts, and
  include completed-plan cleanup in the final acceptance criteria. For shared
  cross-provider plans, place shared protocol, transport, E2EE, allowlist, or
  gap contracts once in their shared owning document (`docs/transport/`,
  `docs/api_support.md`, `docs/attestation_gaps/`,
  `docs/measurement_allowlists.md`, or a dedicated `docs/<subsystem>/`
  directory such as `docs/cache/`) and have per-provider guides under
  `docs/providers/` link to them rather than duplicating them.
- Include an `## Agent handoff protocol` section with a
  `### Execution checkpoints` subsection near the top of the plan so a fresh
  independent agent can resume work without prior conversation history.

Run an independent design review before substantive implementation. Resolve
material findings before building on the affected decisions; when findings
cause substantive plan changes, commit the revised plan and run a fresh design
review on the revision before starting implementation (subject to the
3-review-round escalation limit in [review.md](review.md)).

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
     checkpoints have passed. When an item is `Blocked`, keep `Status` set to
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
  verified. Keep concise review dispositions, root causes, and commit references
  in the checkpoint row or a short review summary section.
- **Keep temporary logs and secrets out of Git; allow supporting plan material:**
  Do not commit verbose test logs, scratch outputs, or unredacted provider
  responses. Record only a brief outcome summary and any local path in the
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
    matching checkpoint rows and revalidate affected checks.
  - Retain implemented steps, identifiers, intended behavior, and acceptance
    criteria instead of deleting completed steps during execution.
  - Mark superseded decisions and their rationale rather than silently rewriting
    original intent.
  - Update maintained guides alongside the implementation they describe; plan
    notes never replace maintained documentation.
- **Batch checkpoint commits around integration boundaries:** Never include
  checkpoint updates in `--fixup` commits, and avoid recording provisional phase
  SHAs in later phase commits before a boundary squash (autosquash rewrites
  those SHAs and can conflict on `docs/plans/*.md`). Record the final squashed
  phase SHAs and boundary review outcome **after** the boundary squash
  completes — either in the first phase commit of the next group, or in a
  standalone checkpoint commit when pausing mid-phase or handing off.
  Clean, coherent implementation commits keep history reviewable and
  bisectable; distinct plan creation, pause/handoff checkpoint, and cleanup
  commits remain on the branch so Git history preserves the plan and review
  record.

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

Execute phases in order using the per-commit review, `--fixup`, integration
boundary, and squashing procedure in [review.md](review.md):

1. Commit each phase with its unit tests and owning documentation updates after
   `make check` passes, and run an independent per-commit review on the exact
   phase SHA.
2. Track defects introduced in the current series with
   `git commit --fixup=<introducing-SHA>` (with a failing-without-fix regression
   test) and pre-existing bugs with standalone fix commits; independently review
   each commit and keep `--fixup` commits unsquashed until the next integration
   boundary.
3. At each named intermediate integration boundary (or the final integration
   boundary for smaller plans), run the fresh integration-boundary review over
   the accumulated commits and full unsquashed `--fixup` set per
   [review.md](review.md), checking for recurring causes, complexity, and
   simpler alternate designs.
4. Once the boundary review converges, if any `--fixup` commits exist in the
   boundary, squash them into their introducing phase commits, verify tree
   parity (`git diff <pre-squash-HEAD> HEAD` is empty), rerun invalidated
   checks (`make check`), and run the fresh post-squash review. (If zero
   `--fixup` commits exist in the boundary, no squash or post-squash review is
   needed.) Record the final phase SHAs and boundary outcome in
   `### Execution checkpoints`. Do not start dependent phases on unresolved
   material findings. Apply the 3-review-round convergence and oscillation
   escalation limit in [review.md](review.md).

Every independent review verifies `AGENTS.md` compliance and inspects freely
for any other defects or simplifications per [review.md](review.md); add
targeted risk areas to reviewer briefs without restricting review scope.

## Whole-changeset review before plan removal

Keep the committed plan intact through the final integration boundary and any
user review rounds. After the final integration boundary converges (and
squashes any fixups) and required plan-completion validation (`make check`,
`make integration`, and `make reports` as applicable) succeeds, run a
whole-changeset review loop before deleting the plan (if the final boundary
review already examined the unchanged net diff `git diff <base>..HEAD` as one
unit with no subsequent non-plan edits, skip this loop):

1. Have a fresh independent reviewer inspect the **net combined diff from the
   starting baseline (`git diff <base>..HEAD`) as one unit**, along with the
   summary of prior findings across phases, checking for cross-phase defects,
   recurring causes, documentation drift, and plan-scope gaps.
2. Evaluate findings and documentation issues against authorized scope and
   preserved security invariants.
3. Fix material defects (security, concurrency, correctness, or inaccurate
   documentation) in `git commit --fixup=<introducing-SHA>` commits with
   regression tests and documentation updates, squash them into their
   introducing phase commits, verify tree parity
   (`git diff <pre-squash-HEAD> HEAD` is empty), refresh any rewritten
   `Commit or ref` SHAs in `### Execution checkpoints`, and rerun invalidated
   checks. Optional late-stage simplifications may be accepted once or deferred
   rather than re-triggering the loop.
4. Repeat step 1 with a fresh reviewer over the updated net diff (covering the
   fixes and full combined diff in one review pass) until a clean pass finds
   zero remaining material defects (subject to the 3-review-round convergence
   and oscillation escalation limit in [review.md](review.md)).

Do not remove a plan while required validation, review, or user review rounds
remain pending.

## Complete the plan and clean up

Once the whole-changeset review loop and user review rounds pass cleanly:

1. **Ensure owning documentation is complete:** Verify that all enduring rules,
   trust boundaries, attestation guarantees, configuration options, and
   limitations live in their owning maintained documents (`README.md`,
   `README_ADVANCED.md`, `docs/api_support.md`, `docs/transport/`,
   `docs/providers/`, `docs/measurement_allowlists.md`,
   `docs/attestation_gaps/`, `AGENTS.md`, and `.github/instructions/`),
   verified against the code and compliant with
   [Writing Style](../../AGENTS.md#writing-style).
2. **Separate unfinished work:** Move any genuinely deferred work into a focused
   active or deferred plan with a concrete next action and acceptance criteria.
   Deferring a finding never waives a security requirement or acceptance check.
3. **Delete the completed plan:** Remove the completed plan file from
   `docs/plans/` (Git history preserves it; do not create a completed-plan
   archive), update any inbound links to point to the owning documentation,
   verify `git diff --check`, and commit the cleanup on the same working branch
   (do not build a separate plan-free branch unless explicitly requested).
4. **Review the final plan-free branch:** Run a fresh independent review over
   the cleanup commit and the final plan-free combined diff
   (`git diff <base>..HEAD`). If material defects emerge, resolve them (using
   `--fixup`, squashing with empty `git diff <pre-squash-HEAD> HEAD` tree
   parity for code changes, or a cleanup commit for documentation-only
   changes), rerun invalidated checks, and repeat until clean (subject to the
   3-review-round escalation limit).

## Report state at handoff

Before handing off to the user, verify that the opening status block,
`### Execution checkpoints`, and `#### Open findings and next action` (for
in-progress plans) match the checkout. Report:

- Working branch, baseline SHA, and reviewed HEAD SHA (or uncommitted snapshot).
- Plan status and whether completed-plan cleanup is finished.
- Validation commands run, their results, and any omitted checks or limits.
- Independent reviews performed (including any targeted focus areas provided)
  and any unavailable reviews.
- Outstanding findings, blockers, or next steps.

Distinguish implementation completion, validation completion, independent review
completion, and permission to push or merge.
