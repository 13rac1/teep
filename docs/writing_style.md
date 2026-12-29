# Writing Style and Approved Terms

Documentation maintenance rules, concrete prose rules, metaphor rules, and terms
of art permitted as exceptions to the ASD-STE100 dictionary (see
[AGENTS.md](../AGENTS.md#writing-style)).

## Documentation maintenance

- **Human-facing vs. internal reference guides:** Writing-style rules apply to
  all maintained documentation (both internal and user-facing) and commit
  messages. User-facing guides ([README.md](../README.md) and
  [CONTRIBUTING.md](../CONTRIBUTING.md)) carry the additional requirement to
  stay task-oriented and readable at a user-appropriate level of technical
  detail (free of internal Go code symbols and agent execution workflows;
  contributor-facing CLI or Make tool names such as `teeplint` and
  commit-attribution policy for agent-assisted commits belong in
  `CONTRIBUTING.md`), linking to reference documents (`docs/transport/`,
  `docs/providers/`, `docs/sensitive_data.md`, `docs/testing.md`,
  `docs/attestation_gaps/`, and `docs/api_support.md`) for exact contracts and
  edge cases.
- **Single ownership and in-place updates:** Place each rule, caveat, and detail
  once in its owning section, integrated into the surrounding structure, and
  link from elsewhere (a brief safety reminder linking to the owning section is
  fine at the point of action). Never append new topics to the bottom of a file
  or under an unrelated heading (readers miss them when looking under the owning
  topic), and never duplicate reference tables across two guides (duplicated
  copies diverge). When a setting, default, policy, or contract
  changes, search across maintained docs to remove every stale copy in the same
  change.
- **No test-internal narration or edit chronology:** Summarize testing
  contracts, boundaries, and entrypoints rather than narrating individual unit
  tests' internal mocks, fixtures, or assertion order; test internals change
  frequently and obscure the stable contract being verified (test source files
  own their own mechanics). Keep changelogs, dated probe narratives, and retired
  plan phase or checkpoint codes out of permanent docs. Runtime sequencing (such
  as "the first request verifies the report; a later invalidation...") and
  factual dates (provider commit pins, dated captures, and certificate validity
  dates) remain valid where they state a current fact.
- **Keep guides current, not backlogs:** Maintained guides state current
  behavior and limitations, linking to an active plan or issue only when work is
  scheduled. Record why a rejected proposal was declined instead of adding
  perpetual revisit notes.
- **Preserve contracts and commands when revising:** Preserve current
  procedures, error conditions, security boundaries, and limitations while
  removing superseded or redundant detail. When condensing prose, do not merge
  distinct CLI commands (`teep verify` vs. `teep serve`), flags or modes
  (`--offline`, `--force`, `allow_fail`, direct vs. gateway), or failure
  behaviors into one generalized statement; keep every documented command
  runnable with required flags or environment variables.
- **Check consumers before renaming or rewording:** Before renaming headings,
  editing code blocks, or changing exact diagnostic strings or config keys,
  cross-check Markdown inbound links and any tests or scripts that assert on
  those strings or keys.
- **State intent for rule restrictions and exceptions:** Every owning rule
  document states the intent of each restriction, prohibition, or exception
  (why it exists and what risk or operational constraint it addresses) inline
  in the rule, so contributors and agents enforce the intended boundary instead
  of mechanically over-enforcing or under-enforcing it. Compact summary bullets
  in `AGENTS.md` either state concise inline intent or link directly to the
  owning section so `AGENTS.md` stays within its 24,000-byte CI limit.

### Owning document map

Keep each subject in its owning document and link from related documents
instead of repeating descriptions that can diverge:

- [AGENTS.md](../AGENTS.md) — core security invariants, concurrency rules, and
  agent constraints loaded at session start (kept at or under 24,000 bytes,
  enforced by CI so agent harnesses do not truncate it).
- [CONTRIBUTING.md](../CONTRIBUTING.md) — contributor workflow, commit rules,
  pull request splitting, pull request templates, and Contributor License
  Agreement instructions.
- [README.md](../README.md) — setup, CLI usage, and configuration examples.
- [README_ADVANCED.md](../README_ADVANCED.md) — architecture and attestation
  overview.
- [docs/api_support.md](api_support.md) — endpoint support matrices and E2EE
  restrictions.
- [docs/sensitive_data.md](sensitive_data.md) — repository-wide sensitive data
  protection, definition of inference content, threat-model scope, loggable
  metadata allowlist, and diagnostic exceptions for paths carrying no user
  inference content.
- [docs/testing.md](testing.md) — repository-wide testing rules, factor
  enforcement in tests, security-boundary test helpers, TLS and cryptographic
  harnesses, parameterized scale bounds, live test opt-in (`-count=1`), and
  captured fixture conventions.
- [docs/transport/README.md](transport/README.md) (with
  [retries.md](transport/retries.md), [redirects.md](transport/redirects.md),
  and [testing.md](transport/testing.md)) — shared HTTP, TLS, authorization
  caching, retry, redirect, shared inference-diagnostic contracts, and
  transport-specific verification and migration test coverage. Update linked
  regression tests and test names when behavior or coverage changes.
- [docs/providers/README.md](providers/README.md) and per-provider files under
  `docs/providers/` — provider architecture, construction (`registry.New`),
  `teeplint` provider-name rules, routing and discovery invariants, reference
  entry points, and per-provider support documentation.
- [docs/measurement_allowlists.md](measurement_allowlists.md) and
  [docs/attestation_gaps/README.md](attestation_gaps/README.md) — measurement
  allowlists, validation coverage, and known attestation gaps (distinguish what
  teep independently verifies from provider assertions and verification
  delegated to a gateway).
- [docs/workflows/review.md](workflows/review.md) — independent subagent review
  workflow, `--fixup` tracking, squashing rules, convergence limits, and
  technical-first documentation and plan review.
- [docs/workflows/planning.md](workflows/planning.md) and `docs/plans/` —
  multi-phase plan lifecycle, active plans, and handoff state reporting
  (`Report state at handoff` for both planned and standalone work).
- [docs/writing_style.md](writing_style.md) — documentation maintenance rules,
  owning document map, concrete prose rules, metaphor rules, and approved
  terms.
- [.github/instructions/](../.github/instructions/) — self-contained CI-side
  GitHub code-review instructions (not for local self-review, which uses
  [docs/workflows/review.md](workflows/review.md)), kept consistent with
  `AGENTS.md` and every owning rule or contract document whose rules it repeats
  (`docs/sensitive_data.md`, `docs/testing.md`, `docs/transport/`,
  `docs/workflows/`, `CONTRIBUTING.md`, `docs/providers/README.md`,
  `docs/writing_style.md`); update matching review instructions in the same
  change and never retain conflicting or weaker security requirements.

## Concrete prose rules

- **Write directly without pseudo-legal phrasing:** State what the code does
  ("blocks the request", "does not fall back", "requires valid attestation")
  instead of vague shorthand or bureaucratic framing ("captured policy
  eligibility", "historical completion authority", "does not certify"). Avoid
  using protocol terms such as `"authority"`, `"claim"`, and `"proof"` as
  bureaucratic filler (for example, `"historical completion authority"` or
  asserting an unverified check `"proves"` safety); use them for concrete
  cryptographic, certificate, JWT, or protocol mechanisms (plain English phrases
  such as `"security claim"` or `"outdated claim"` remain fine when referring
  to a stated guarantee).
- **Lead with behavior, not repeated disclaimers:** State what a feature does
  rather than adding repeated negative disclaimers about what it does not do
  or does not prove. State a shared scope limit or trust boundary once at the
  top of a document or section rather than repeating the same boilerplate caveat
  after every subsection; add inline caveats only to prevent concrete
  misunderstandings or safety mistakes.
- **Omit filler qualifiers:** Omit filler qualifiers (`"ordinary"`,
  `"applicable"`, `"disposable"`, `"harmless"`, `"affected"`, `"actual"`,
  `"deliberate"`, `"relevant"`, `"truthful"`, `"honest"`, `"real"`) that add
  ambiguity without distinguishing concrete behavior. Use distinguishing
  adjectives (`"selected"`, `"configured"`, `"existing"`, `"matching"`,
  `"explicit"`, `"saved"`, `"current"`, `"retained"`) only when they separate
  two concrete cases in context.
- **Complete sentences, short paragraphs, and concise tables:** Write complete,
  grammatical sentences with articles (`a`, `an`, `the`) and clear active
  subjects. Avoid clipped telegram-style prose, dangling modifiers (write
  "`teep` rejects the response rather than falling back to plaintext", not "the
  response is rejected rather than falling back to plaintext"), and `+` used as
  a prose conjunction (write `and` or `with`). Keep paragraphs short (generally
  1–4 sentences, one idea per paragraph) and keep Markdown table cells concise.
- **Avoid dense noun-chains:** Do not stack nouns or modifiers into dense
  noun-chains (such as "shared transport cache attestation verification check")
  that obscure which word modifies which; break them into clear subject-verb
  clauses.
- **Avoid ambiguous slash-joined compounds:** Do not pack multiple concepts into
  slash-joined compounds (such as "policy/key/cache validation" or
  "retry/invalidation") that blur whether items are alternatives, combinations,
  or separate failure modes. Spell out separate items with commas and
  conjunctions, or split them into bullets. Reserve slashes for file paths,
  URLs, `owner/repo` names, and standard protocol or identifier forms such as
  `HTTP/2`, `ACI/1`, `UID/GID`, or `IPv4/IPv6`.
- **Keep internal process terms and opaque audit IDs out of prose:** Keep
  internal process terms (review rounds, cleanup passes, or plan phases) out of
  all maintained documentation (internal and user-facing), code comments,
  commit messages, and pull request or issue drafts because process chronology
  loses meaning once the change merges and obscures current contracts (workflow
  documents under `docs/workflows/` and CI review instructions under
  `.github/instructions/` may use these terms because they define review and
  planning procedures, and active plans and plan-lifecycle commits — plan
  creation, pause or handoff checkpoints, and plan cleanup — may name the plan
  phase or cleanup they record). Keep opaque audit or review finding identifiers
  (for example, `F9`) out of all maintained documentation, code, commit
  messages, and pull request or issue drafts, because they lose all meaning
  once the review thread or plan is gone.

## Allowed metaphors

A metaphor is allowed when it is the name of the thing. It is not allowed when it decorates a name that already exists. Removing an established name costs the reader the link to a definition they can look up.

A metaphor is a name when it has a definition that people outside this project share, and a reader who does not know it can look it up and find that definition. Test: could it be the title of a section in a reference book about the subject?

Replace a metaphor when any of these is true:

1. A plain word has the same meaning. A `gate` is a check. Code is not `wired`, it is connected, invoked, enabled, or configured — use the one that states what happened. You do not `hit` an endpoint, you send a request to it.
2. The word rates the code instead of describing it. A `sanity check` says how much the author trusts the check, not what the check does. `quick`, `simple`, and `best` fail the same way.
3. The word is less exact than the thing it names. `byte-level surgery` does not say which bytes change. A `generous` timeout does not say how long.
4. The word is borrowed from another field and a common word means the same thing. A `gloss` is a definition. A `corpus` is a set of files.

A term that is a name can still be wrong in one place. Use it only where its definition holds. Check the approved terms below before you replace a word.

The word "gate" refers only to a physical fence. Do not use it for checks, conditions, or enforcement.

## Target writing style examples

- Avoid: "Applicable provider retry/invalidation policy eligibility does not
  certify the affected cached authorization after a trust/key failure."
  Prefer: "An E2EE decryption or SPKI binding failure invalidates the cached
  authorization and forces a fresh attestation before the next request."
- Avoid: "Shared verification cache admission time check enforcement preserves
  ordinary client cancellation isolation without triggering fallback."
  Prefer: "Shared verification runs under a server-owned context, so one
  client's cancellation does not cancel verification for other waiters or
  invalidate the cached authorization."
- Avoid: "The actual endpoint/encryption restrictions are enforced rather than
  falling back to plaintext."
  Prefer: "`teep` enforces authenticated encryption on every supported route
  and blocks requests instead of falling back to plaintext."

## Approved terms

### Project

- `fail closed` / `fail-closed` — reject or block when validation cannot complete.
- `allow_fail` / `allow-fail` — the factor allowlist config field.
- `nil-safe` — a method that accepts a nil receiver.
- `org` — a GitHub organization, for example `tinfoilsh`.

### Security

- `trust root` — the root of a verification chain. Use it in place of `trust anchor`.
- `TOFU` — Trust On First Use (as in SSH host-key pinning and RFC 7435): an operator
  decision to pin an observed key, signer, or measurement without an existing trusted
  reference.
- `trust boundary` — the line between code that is verified and code that is not.
- `attack surface` — the set of entry points an attacker can reach.
- `defense in depth` — a check of a different kind that still provides security when another
  check or process fails. Example: Certificate Transparency verification of the CA-issued
  certificates on the NVIDIA and Intel endpoints. Not `double enforcement` — the same property
  re-checked in a second place, which drifts from the first check and is not wanted. Check each
  property in one place with clear ownership, then treat it as an invariant downstream.
- `cache poisoning` — writing an attacker-chosen value into a cache that other requests read.
- `front-running` — inserting a record into a transparency log before the legitimate one.
- `security theater` — a measure that produces the appearance of security and no security.
  Use it only where the measure has no effect. A measure that helps an attacker is worse than
  theater and must be described directly.

### Systems

- `source of truth` — the single authoritative location for a piece of data.
- `fast path` / `slow path` — the branch taken when a cache or precondition is satisfied, and
  the branch taken when it is not.
- `happy path` — the execution route where no error branch is taken.
- `thundering herd` — many waiters proceeding at once when one shared result expires.
- `fan out` — starting one unit of work per item concurrently.
- `thrashing` — repeated eviction and refetch of the same cache entry.
- `sticky` routing / sessions — sending related requests to the same backend.
- `stale` / `fresh` — outside or inside a cache TTL.
- `graceful shutdown`, `drain`, `in-flight` — the `http.Server.Shutdown` vocabulary: stop
  accepting connections, then finish the requests already started.

### Formats and protocols

- `handshake` — the TLS protocol exchange.
- `magic bytes` — the leading bytes that identify a file format.
- `checkpoint` — the signed statement of a transparency log's size and root hash
  ([C2SP tlog-checkpoint](https://github.com/C2SP/C2SP/blob/main/tlog-checkpoint.md)).
- `tile` — a fixed-size block of hashes from a transparency log's Merkle tree, served as a static file
  ([C2SP tlog-tiles](https://github.com/C2SP/C2SP/blob/main/tlog-tiles.md)).
- `shard` — one of the independent trees into which a transparency log is split over time.
- `keyless signing` — Sigstore signing with a short-lived certificate that Fulcio issues to an
  OIDC identity, with no long-lived signing key.

## Adding a term

Show that the term is a name under the rule above: it has a definition shared outside
this project, a reader can look it up, and no plain word carries the same meaning. Add it to this
file in the same change that first uses it, so the reviewer decides both together.
