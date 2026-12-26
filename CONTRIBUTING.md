# Contributing to teep

Thank you for your interest in teep. This document tells you how to prepare a
change and what you must agree to before we can merge it.

## Before you start

Read [AGENTS.md](AGENTS.md). It contains the rules for all code in this
repository: teep fails closed, every forwarded request must have valid
authorization from fully verified attestation, cryptographic comparisons are
constant-time, and shared state must be safe for concurrent use. A change must
not weaken or bypass the validation of a factor, except as AGENTS.md permits.

For a large change, open an issue first and describe the problem and your
plan.

## Prepare a change

1. Add unit tests for new code, integration tests for new providers or major
   features, and a regression test for each code or behavioral bug fix and
   review finding per [docs/testing.md](docs/testing.md).
2. Run `make check` before each commit. It runs go vet, teeplint, the
   go mod tidy check, gofmt, golangci-lint and the unit tests with the race
   detector. When running filtered `go test -run` commands, verify nonzero
   tests executed (`go test -run` exits 0 when no test name matches). For
   doc-only commits, check local links and run `git diff --check`.
3. For a major feature, also run `make integration` and `make reports`. The live
   tests need provider API keys or a config file (see
   [README.md](README.md#environment-variables)).
4. Keep commits isolated and split pull requests per [Commits](#commits) and
   [Pull requests](#pull-requests). Never add code that preserves known wrong
   behavior so that other work can proceed (hiding defects behind workarounds
   compounds security risk); fix the bug or record it in an issue.
5. Update the documentation in the same change that alters behavior.
   [The owning document map](docs/writing_style.md#owning-document-map) lists
   which document holds which subject.
6. Stage only the files that you changed. Do not use `git add .` or
   `git add -A`, so unrelated tracked, untracked, or secret files are not
   accidentally committed. Keep `.env`, local secret configs, and unredacted
   captures untracked and out of default unit tests.

## Commits

- Organize multi-phase changes into clean, coherent commits (one commit per
  logical change or isolated bug fix) to keep history reviewable and
  bisectable.
- Put each bug fix in its own commit, named as a fix in the subject, with a
  regression test that fails without the fix and the documentation that
  described the old behavior. Do not mix unrelated refactors or feature changes
  into a bug-fix commit.
- Write the commit subject in the imperative, for example
  "Reject unknown fields in the Tinfoil report".
- In the commit message, state the problem, why this change, its effect for
  the user, and what a reviewer must check to verify it. Explain how the code
  works in the code and its comments, not in the commit message. The owning
  reference document holds the contract. Review history and check output stay
  in the review and the check.
- For commits written with coding-agent assistance, end the commit message with
  two standard Git trailers: `Ruleset: AGENTS.md` followed by
  `Co-Authored-By: [Harness] [Model] <[email]>` — naming the harness without
  its vendor or brand prefix (for example, `Antigravity`, `Codex`, or
  `Claude Code`), the model, and the harness email address (with no comma, no
  reasoning field, and no trailing text after `>` so GitHub parses the
  co-author cleanly). Use `<antigravity@google.com>` for Antigravity,
  `<noreply@openai.com>` for Codex, and `<noreply@anthropic.com>` for Claude
  Code — for example:

  ```text
  Ruleset: AGENTS.md
  Co-Authored-By: Antigravity Gemini Neon <antigravity@google.com>
  ```

  When a harness hides the exact model sub-version, report only what the
  harness exposes (such as
  `Co-Authored-By: Codex GPT-6-Class <noreply@openai.com>`) rather than
  guessing an unexposed version. When squashing a follow-up fix written by a
  different coding agent into an earlier commit (see
  [local-branch squashing](docs/workflows/review.md#local-branch-squashing-and-post-squash-review)),
  keep one `Ruleset: AGENTS.md` trailer and both `Co-Authored-By:` trailers so
  each agent's contribution remains recorded. Separating `Ruleset: AGENTS.md`
  onto its own trailer keeps `Co-Authored-By:` valid for GitHub attribution
  while letting reviewers confirm that an agent-assisted commit followed
  `AGENTS.md` and its linked ruleset docs.
- Keep opaque audit or review finding identifiers and internal process terms
  out of code, docs, commits, and pull request or issue drafts per
  [docs/writing_style.md](docs/writing_style.md#concrete-prose-rules).

## Pull requests

- Related bug fixes, bugs found during other work, hardening, and multi-phase
  plan work may share a pull request when each bug fix and logical change stays
  in its own commit.
- To reduce review friction and avoid delaying uncontroversial work behind open
  decisions, split a change into its own pull request when it promotes a factor
  from allowed to enforced (see
  [AGENTS.md](AGENTS.md#enforcement-and-allow_fail)), requires its own
  multi-phase plan, changes repository rules (`AGENTS.md`, `CONTRIBUTING.md`,
  `docs/sensitive_data.md`, `docs/testing.md`, `docs/workflows/`,
  `docs/writing_style.md`, `.github/instructions/`, or rule sections of
  `docs/providers/README.md` — updating its `Supported Providers` table stays
  in the provider pull request), or raises a design
  question (`Point of discussion`)
  that would delay merging unrelated work. A pull request that adds or changes
  repository rules must also include the code, test, and documentation fixes
  needed to bring the repository into compliance with those rules; do not open
  a ruleset pull request that leaves known violations unfixed (avoiding
  aspirational rule drift).
- Follow [the pull request template](.github/PULL_REQUEST_TEMPLATE.md):
  Problem, Change, Effect, and To verify, and add a Point of discussion only
  for a design question that the reviewer must decide.
- A documentation-only pull request for a security or architecture document
  (`docs/attestation_gaps/`, `docs/providers/`, `docs/transport/`,
  `docs/sensitive_data.md`, `README_ADVANCED.md`,
  `docs/measurement_allowlists.md`, or `docs/api_support.md`) uses
  [the document template](.github/PULL_REQUEST_TEMPLATE/document.md), and a
  plan-only pull request under `docs/plans/` uses
  [the plan template](.github/PULL_REQUEST_TEMPLATE/plan.md) (mixed code and
  plan pull requests, non-security documentation pull requests, and ruleset
  pull requests use the default pull request template). Choose a template
  with `gh pr create --template <name>.md` or `?template=<name>.md` on the
  compare URL.

## Writing style

Write documentation, comments, commit messages, pull request and issue drafts,
and user-visible strings in Simplified Technical English (ASD-STE100): active
voice, one meaning per word, the plain word for the thing.
[docs/writing_style.md](docs/writing_style.md) holds the documentation
maintenance rules, owning document map, concrete prose rules, metaphor rules,
and approved terms.

## Maintainer edits

When a pull request allows maintainer edits, a maintainer may add a commit to
finish small items named in review (such as documentation wording, a rebase
conflict, or a test rename), notes the addition in a comment, and does not
rewrite the author's commits. Design decisions stay with the author or are
decided openly on the pull request.

## Licensing of contributions

Teep is distributed under the [AGPL-3.0](LICENSE). The copyright holders,
Bradley Erickson and Mike Perry, also offer teep under other terms. For
this, they need a copyright and patent license from each contributor. The
license passes to their successors and assigns, so that they can transfer it
later without a new signature from you. We accept contributions only under the
[Individual Contributor License Agreement](CLA/INDIVIDUAL.md) (CLA), version 1,
tag `cla-v1`. You keep the copyright in your contributions.

How to sign:

1. Open your first pull request. Connect the e-mail address of each commit to
   your GitHub account.
2. The CLA check adds a comment with a link to the agreement. If your pull
   request is older than the check, comment `recheck` first.
3. Read the agreement. To sign it, post this comment on the pull
   request, with no other text:

   ```
   I have read the teep Contributor License Agreement and I sign it.
   ```

You sign each version of the agreement one time. The CLA check then does not ask
you again. Your signature also covers the contributions that you made before you
signed.

The CLA check stores a record of your signature in a private repository of the
copyright holders. The [agreement](CLA/INDIVIDUAL.md#how-to-sign) lists what it
records. When the pull request is closed, merged or not, the check locks its
conversation.

If you contribute as part of your work, your employer can own the copyright in
your contributions. Read section 4 of the individual agreement before you sign.
If you need it, first ask your employer to sign the
[Corporate Contributor License Agreement](CLA/CORPORATE.md) and to list you on
its Schedule A. A representative of your employer signs through a public issue;
[How to sign](CLA/CORPORATE.md#how-to-sign) gives the steps. After a copyright
holder answers on the issue that the signature is recorded, sign the individual
agreement.

### Versions of the agreement

Each version of the agreement has its own tag, such as `cla-v1`. A published
version does not change. If we publish version 2, the check asks you to sign it
on your next pull request. Your signature on version 1 stays in force for the
contributions that it covers.
