<!-- REVIEW: before approval, the reviewer checks each statement about teep
in the code, with file and function, and each statement about a provider at
the commit or dated capture that the document cites. A statement without a
source that a reviewer can check does not go in.

META-RULE: Readability, technical accuracy, and completeness take precedence
over strict template structure. If any rule in this template overly constrains
a gap document — causing loss of technical detail, reader confusion, or poor
readability — do NOT force the document to fit. Flag the friction to a human
with a suggested update to TEMPLATE.md.

SCOPE: This directory documents provider, protocol, and hardware attestation
shortcomings that prevent an independent verifier from verifying a security
property even if it tried.
- Do NOT add a gap document for verifier-only limitations (things teep merely
  does not verify or probe yet). File those as teep issues or record them in
  the provider's doc under `docs/providers/`.
- Caution: before adding a document whose impact is purely operational (no
  direct confidentiality or integrity exposure), confirm the shortcoming is in
  the provider's API or protocol rather than a missing client option or
  verifier design choice.
- When a provider fixes a documented gap and teep no longer accepts the
  affected format, record the resolution (citing the fixing commit or capture)
  in one commit, then delete the document and remove its `README.md` entry in
  a follow-up commit so git history records why it was removed. -->

# [Gap Title]: [Concise Description]

<!-- TITLE: Name the specific gap or provider assessment. Examples from
existing reports:
  - "Dstack Integrity Chain: In-Band Discovery Gap"
  - "NearCloud E2EE: Gateway Header-Forwarding Gaps"
  - "Hardware Attestation Binding Issues and Mitigations"
  - "Sek8s Integrity Chain — Chutes Provider"

A document may cover multiple gaps if they are deeply interrelated — shared
mitigations, compound attack scenarios, or gaps that only make sense when
analyzed together. If splitting the gaps into separate documents would cause
massive duplication in the Remediation section, keep them together and track
them as named sub-problems (e.g., "Gap 1", "Gap 2") throughout.

A document may also be a **provider assessment** (or **multi-provider
shared-architecture assessment**) — a comprehensive analysis of one or more
providers' attestation posture, covering both what can be independently
verified and where gaps remain. Provider assessments use this template with the
optional Verification Surface section included.

A document may also be a **protocol or specification audit** — an analysis of
normative security limits and deployment requirements in a specification. Place
the audited specification version and commit hash in a 1-line note *after* the
opening TL;DR (not a multi-line changelog above the TL;DR), keep specification
section numbers (`§`) out of The Problem and Impact, and separate unstated
protocol omissions from limits the specification explicitly states. When a
specification audit is paired with a deployment assessment, the specification
audit owns normative protocol gaps (with minimal illustrative examples) and the
deployment assessment owns live captures and provider matrices, linking to the
specification audit by heading anchor rather than numeric list indices. -->

<!-- OPENING PARAGRAPH: 1-2 sentences (TL;DR). State the scope and the
bottom-line risk so a product manager can decide in five seconds whether to
keep reading. Do not repeat the architectural explanation that belongs in
The Problem below. No low-level spec or register identifiers, no capture dates,
and no teep internals. -->

## The Problem

<!-- Plain language. Explain the architectural reason the gap exists, why it
matters for confidentiality or integrity, and what a user still keeps when the
client runs every check available today. Keep this section purely conceptual
so a reader absorbs the high-level thesis uninterrupted: use 1-2 short
paragraphs (up to 3 short paragraphs when addressing a deliberate architectural
trade-off), or a short lead paragraph followed by 2-3 high-level theme bullets
for multi-gap reports, plus a 1-2 sentence closing "what a user still keeps"
note (leave per-gap controls to Current controls and Control gap in Impact
below). Reserve tables in The Problem strictly for multi-provider
architecture/topology comparisons (where rows are providers, not gaps); place
per-gap summary tables at the top of Impact instead so they do not interrupt
the conceptual framing. Do not open with a merged list of attackers; per-gap
attacker scenarios belong in Impact below.

Write for someone who knows what TEE attestation is and why it matters, but
does not know the specifics of TDX registers, SPDM sessions, or dstack event
logs. Avoid low-level spec and implementation identifiers (specification section
numbers, hardware register names, exact JSON field or message names, internal
daemon/component names, and teep factor names): use plain architectural roles
here and keep subsystem names in Technical Background, Detailed Gap Analysis,
and Remediation. Common engineering and security concepts (such as TLS,
forward secrecy, key rotation, webhook, or HTTP status codes) are fine when
they make the explanation clearer.

Write for the product manager responsible for the provider's infrastructure —
they may have no knowledge of teep or how it works. Do not mention teep in
this section.

For industry-wide gaps (hardware limitations, protocol-level omissions) that
affect the entire ecosystem rather than a single provider, write for the
broader infrastructure audience. Frame the problem in terms of what the
technology stack does not provide, not what any particular provider failed
to do.

When the current design provides a concrete operational property that follows
directly from its architecture (such as centralized routing and billing,
smaller unbundled container images, or avoiding per-request quote generation
when serving cached attestations), state that property directly without
requiring a provider statement or benchmark. Do not attribute unstated motives
to the provider unless cited, and do not assert non-obvious or
deployment-dependent performance gains without evidence. Explain the concrete
risk or cost the current trust boundary creates (such as a larger trusted code
base, multi-tenant attack surface, or unexpected capability exposure), and state
directly how the remediation preserves that operational property without
expanding the plaintext or verification boundary. Leave the specific
architectural alternatives to Remediation. Do not invent an operational
property for clear implementation oversights, CI/CD omissions, or hardware
limitations. -->

## Impact

<!-- Concrete risks. Distinguish security impact from operational impact.

For multi-gap reports, place an optional compact summary table first under
`## Impact` (for example, `Gap | Risk | Remediation`, with an optional
`Category` or `Timeline` column when helpful), introduced by a 1-sentence
cue so the table does not appear unannounced (for example: "The table below
summarizes the gaps in this report and links each one to its impact breakdown
and remediation:"). Keep cells concise (~5–10 words per cell rather than full
sentences). Hyperlink each gap name to its `###` / `####` heading in
`## Impact` below, and hyperlink the remediation text (or named path/layer
labels such as `Path A`, `Baseline 1`, `Layer 2`) to its matching `###` /
`####` subsection in `## Remediation` (linking to the grouping `###` subsection
when fixes are bullets). When remediation has mutually exclusive paths, reflect
both paths concisely in the remediation column rather than forcing a single
remediation per row.

For reports with security impact blocks, place a 1-sentence lead-in immediately
above the first five-field block so the five fields read clearly without
guesswork (for example: "Each gap below identifies what is exposed, who can
exploit it, how the attack works, what limits the attack today, and where
current controls fall short."). Operational-only reports omit this five-field
lead-in and instead open with a brief non-exposure statement per below.

For each security impact item (one per gap), write these five labelled lines
in this order (optionally note an active-vs-upcoming timeline in the gap
heading when a report mixes active exposures and an upcoming change):

  - **Exposure:** what the attacker reads, changes, or controls (state this
    first so readers see what is at risk immediately, without relying on
    pronouns from later lines).
  - **Attacker:** who can exploit the gap and from what position (an operator,
    a reseller, an active network intermediary, a holder of a credential).
  - **Attack:** the action the attacker takes, in plain words.
  - **Current controls:** only what limits the attack today, or `None.`
  - **Control gap:** where current controls fall short — missing controls,
    limitations, flaws, bypasses, or inconsistent application.

Keep **Current controls** and **Control gap** strictly separated:
- **Completely absent controls:** Write `None.` under **Current controls** and
  state the absent control or property under **Control gap**.
- **Partial, limited, flawed, or inconsistently applied controls:** Under
  **Current controls**, state only the narrow scope that the control actually
  enforces today, stated neutrally so it does not read as adequate or complete.
  Do not attach inline caveats ("though...", "however...", "except...") to
  **Current controls**. Put every limitation, flaw, bypass, scope boundary,
  inconsistent deployment, and absent security property under **Control gap**.
- **Property, not solution:** **Control gap** describes what security property
  is missing or broken, not the specific engineering options or trade-offs
  (those belong in Remediation).

When a gap has multiple independent bypasses or missing checks, use short
sub-bullets under **Control gap** rather than packing every clause into one
sentence. When a single technical gap produces multiple distinct harms (for
example, model substitution and safety-alignment bypass from unattested
weights), use one five-line block with short sub-bullets under **Exposure**
rather than repeating identical attacker blocks. When multiple gaps share the
same downstream compromise, cross-reference the shared outcome concisely in
**Exposure** instead of repeating identical lines verbatim. Avoid trailing summary paragraphs below the five bullets when **Control gap**
already states the missing property. Secondary or compound security exposures
that do not merit a full top-level gap may be noted as a standalone bold
paragraph (or a `###` / `####` subsection) in this section rather than under
Operational Impact — do not write them as a trailing `-` bullet immediately
after the previous gap's `**Control gap:**`, which merges them into that gap's
five-field list.

Operational impact items do not need an attacker block; write them as concise
bullets under an `### Operational Impact` subsection. When a gap has no direct
confidentiality or integrity exposure (for example, an API-discovery gap that
prevents pre-use probing while live requests remain encrypted), do not invent a
contrived five-line attacker block — state clearly that live requests are not
exposed and document the consequence under `### Operational Impact`. When an
attacker can deliberately trigger the same availability failure that also
occurs from routine outages or upgrades, put the deliberate attack in a
five-line Security Impact block and put non-adversarial outages or upgrades in
`### Operational Impact` without duplicating the shared outcome.

The same language rule as The Problem applies: avoid specification section
numbers, hardware register names, exact field/message names, and teep factor
names, while keeping plain security and engineering terms that clarify the
risk. Frame severity clearly.

Before listing impacts, verify that no compensating controls exist elsewhere in
the protocol. Check for: signing key rotation schedules, alternative
authentication, request nonces that prevent replay, independent freshness
mechanisms, and any other means by which the protocol achieves the same goal
through a different path. If compensating controls exist, the gap may be a
best-practice violation rather than a security vulnerability. The **Current
controls** line names the controls that this check finds, and **Control gap**
explains why they do not close the exposure.

For gaps in the industry-wide hardware or protocol stack where no compensating
controls currently exist, write `None.` under **Current controls** and frame
the unmitigated attack surface under **Control gap**. Defer mitigation analysis
to the Remediation section.

Distinguish security impact from operational impact:
- Security impact: What can an attacker do? Can they impersonate hardware,
  replay credentials, bypass checks? What is the concrete attack scenario?
- Operational impact: What reliability, performance, or availability
  consequences result? Does the gap force workarounds that increase fragility?
  Frame operational impact for any security-conscious consumer of the
  provider's service — do not reference teep factor names, workarounds, or
  internals.

If the gap is a standards violation but has no identifiable security impact
beyond best practice, note this explicitly — it may belong in a nitpick
category rather than a gap report.

Check before you finish: a reader who does not know the protocol can name
the attacker, the exposure, what exists today, and the control gap from each
security impact item without backtracking.

Examples of good impact framing from existing reports:
- "A forged quote is cryptographically indistinguishable from a legitimate one"
- "The gateway can observe all non-chat traffic"
- "Embedding vectors leak semantic content"
- "Voice data contains biometric identifiers" -->

---

## Technical Background

<!-- OPTIONAL for short, focused gap reports where the gap is
self-explanatory or already covered by a linked document (a single diagram or
table may be enough). Otherwise, provide the foundational knowledge a reader
needs to understand both the gap analysis and the proposed remediations. Write
for an engineer who is familiar with TEE attestation in general but does not
know the specifics of the subsystem where this gap lives.

Cover the relevant architecture, protocols, register meanings, standards, or
deployment patterns — whatever prerequisite knowledge is needed so that
the Detailed Gap Analysis section can reference specifics without stopping
to explain them, and the Remediation section's proposed solutions make sense.

Examples of what belongs here:
- A primer on TDX measurement registers and what each one covers
  (dstack_integrity.md: "TDX Measurement Registers", "Full Dstack TDX Authentication")
- The provider's TEE architecture and request flow (for example, a CPU ↔ GPU
  or client ↔ gateway ↔ inference trust-boundary diagram)
- Protocol mechanics relevant to the gap (key exchange, attestation evidence
  format, event log structure)
- A concise deployed-precedent comparison table showing how another provider
  handles the same architectural constraint, when that clarifies why the gap
  is avoidable in a focused gap report.

Mermaid diagrams, ASCII architecture diagrams, and register tables are
welcome. The goal is a self-contained reference that makes the rest of the
document accessible to someone encountering this subsystem for the first time.

For remediation surveys where multiple options each require their own
substantial prerequisite knowledge, keep this section focused on background
that is SHARED across all options — what every reader needs regardless of
which remediation they care about. Option-specific background (e.g., a
protocol primer needed only for one remediation approach) belongs with that
option's subsection in Remediation. This keeps Technical Background lean
and avoids a wall of unrelated protocols upfront.

-->

---

## Verification Surface

<!-- OPTIONAL — include this section only for provider assessment documents
that analyze an entire provider's attestation posture. For focused gap reports
(single gap or tightly related set), skip this section entirely; Technical
Background provides sufficient context.

This section documents what a remote verifier can independently enforce
today and how:

- Hardware-attested measurements that can be pinned and verified
  (e.g., firmware identity, boot chain registers, key bindings).
- Cryptographic bindings the provider exposes in attestation evidence.
- Collateral checks (certificate chains, TCB freshness, debug flags).
- The enforcement status of each property (enforced, enforceable with
  configuration, not yet enforceable).

This section describes WORKING VERIFICATION ONLY — what is currently
enforced or enforceable and how. Gaps, missing verification, and
properties that depend on trusting the provider's implementation belong
in Detailed Gap Analysis below.

Write for any security-conscious consumer of the provider's service.
Describe what external clients can verify about the provider's TEE
deployment in terms of the attestation evidence and cryptographic
properties available to any remote verifier.

Cross-provider comparison tables may be included here when they help
contextualize the verification surface against a known baseline (e.g.,
comparing a novel provider architecture against a well-understood one). For a multi-provider shared-architecture assessment, lead this section with a
`Property | Provider A | Provider B | ...` matrix so readers can compare what
any remote verifier can check across providers at a glance; rows verified by at
least one provider may show absence or self-assertion for the other providers,
while properties verified by no provider belong in Detailed Gap Analysis. Keep
teep-specific factor names, `allow_fail` defaults, and Go symbols in Teep
Status below.

For provider assessments where server-side-only security mechanisms
(admission controllers, boot enforcement, runtime re-attestation) form part
of the provider's security story but are not client-verifiable, summarize
them here to establish context. In Detailed Gap Analysis, present the evidence
that those mechanisms are unverified or unexposed; put what happens if they
fail in Impact (under **Attack** and **Control gap**) rather than repeating
Impact bullets as a separate "Residual Trust Assumptions" list. -->

---

## Detailed Gap Analysis

<!-- Evidence that the gap exists. This section diagnoses the PROBLEM, not the
solution. Analyze the provider's infrastructure, source code, deployment
configuration, and/or protocol behavior to demonstrate exactly where and how
the gap manifests.

The evidence may take different forms depending on the gap's nature:

- **Provider-specific gaps:** Source code analysis (specific files, functions,
  line numbers, pinned to full GitHub commit hashes rather than floating
  branch names like `main`), protocol traces, observed behavior, integration
  test results.
- **Industry-wide gaps:** Published vulnerability research, standards and
  specification analysis demonstrating the absence of a required binding or
  mechanism, architectural analysis showing why independent subsystems cannot
  be linked by existing protocols.
- **Compound attack construction:** For gaps whose full severity only becomes
  apparent through a multi-step attack scenario, construct and walk through
  the attack here. If the attack demonstrates the unmitigated gap, it belongs
  in this section. If it demonstrates the residual risk of a specific partial
  mitigation, it may belong in Remediation alongside that mitigation stage
  (see Remediation guidance below).

Do NOT put remediation approaches, solution designs, or "how this could be
fixed" content here — that belongs in the Remediation section below. Do NOT
place `Exposure / Attacker / Attack / Current controls / Control gap` blocks
inside Detailed Gap Analysis (they belong in Impact). Keep teep-specific factor names, `allow_fail`
defaults, integration test names, and TODOs in Teep Status.

Keep Detailed Gap Analysis scannable:
- Use `###` subsections (not flat numbered list items) for multi-paragraph gaps,
  and keep paragraphs concise (~4-6 lines). Achieve concise paragraphs by
  splitting or bulleting, not by dropping concrete numbers, attack paths, or
  compensating nuances; keep a brief transition sentence when moving between
  distinct attack surfaces.
- For reports with 5 or more gaps of uneven severity — or a large report where
  one gap spans multiple attack surfaces (such as tools, file handling, and
  routing) — group subsections by theme or severity tier rather than listing
  them in one flat sequence.
- In specification audits, place relevant section numbers in a 1-line
  `**Spec basis:** §...` line per gap rather than packing many `§` citations
  into prose paragraphs.
- Separate provider or protocol gaps from verifier implementation gaps; keep
  teep-specific TODOs and workarounds in Teep Status rather than mixing them
  into a flat provider-gap list.

Subsection as needed. Examples from existing reports:
- `dstack_integrity.md`: "Publicly Available Reference Values" with
  per-register breakdowns
- `near_gateway_integrity.md`: "Partial Gateway-Side Backend Verification
  for NEAR's Fleet" — pinpointing which admission checks the gateway omits

-->

---

## Remediation

<!-- What the provider (or protocol/hardware ecosystem) should change to close
the gap. This is where solution approaches, fix designs, and alternative
implementation strategies belong. When a fix also requires generic
verifier-side behavior (for example, bounded discovery or protocol checks that
apply to any verifier), describe those generic requirements briefly without
naming `teep`, Go symbols, or teep factor names. Highlight critical validation
hazards explicitly (what breaks if a verifier omits a check); when there is a
temptation to mention `teep` earlier (such as a known verifier defect or
implementation detail), keep the prose verifier-neutral and hyperlink the
hazard phrase to the relevant `## Teep Status` subsection, provider doc, or
teep issue instead. Keep teep-specific status, workarounds, and TODOs in
`## Teep Status`.

Match the structure of this section to how the changes relate to each other:

- **Single fix:** Describe the concrete change directly: reference source
  files, API fields, protocol extensions, or configuration changes.
- **Independent or complementary fixes:** When a report covers multiple gaps or
  a baseline change that combines with other fixes, give each change its own
  named subsection (for example, grouped by gap, or a Baseline subsection plus
  targeted fixes). Do not call non-exclusive fixes "Options". For short focused
  reports (under ~200 lines) with 2–3 brief complementary fixes, concise bolded
  bullets are acceptable instead of separate `###` subsections.
- **General design plus reference implementation:** When presenting a general
  remediation design alongside an existing third-party reference implementation,
  present the reference implementation as an example of the design rather than
  as a separate competing "Option".
- **Mutually exclusive architectural paths:** When multiple competing designs
  solve the same gap with different trade-offs, present only those competing
  designs as alternatives (for example, "Path A" and "Path B", or "Alternative
  Approaches") with their trade-offs, provider-side and verifier-side
  requirements, and residual risks.
- **Layered defense-in-depth plus alternatives (industry-wide surveys):** When
  a survey combines additive layers/stages with competing alternatives inside
  one layer, organize by layer or stage first and present competing designs
  inside that layer, keeping heading depth to `####` or shallower.
- **Evaluated approaches that do not close the gap:** When a survey evaluates
  non-viable approaches to explain why they are insufficient, place them in a
  clearly labeled subsection separate from recommended paths.

Approach-specific prerequisite knowledge (protocol primers, register mappings,
architecture diagrams) that is not shared across the whole report belongs with
its subsection here, not in the top-level Technical Background section. Call out
cross-component wire-format or schema coupling (for example, typed request
deserialization vs. strict outer-envelope validation) so multi-component fixes
do not read like isolated header or config edits.

### Optional Summary or Sequencing

Include a summary table or rollout sequence only when it clarifies a staged
trajectory where complementary changes build on each other, or when comparing
trade-offs across competing paths. Do not force mutually exclusive tracks into
a single priority order. -->

---

## References

<!-- Papers, repositories, specifications, documentation links.

Use markdown links directly to URL sources throughout the document, pinning
external GitHub source links to full commit hashes so line numbers stay valid
as upstream repositories change. For non-GitHub living documentation (vendor
docs, web specifications), include the specification version or access date.
This section should list all such links used in the document. Related gap
documents and provider docs listed here should also be linked inline in the
body where relevant rather than buried only in References. Linking empirical
capture files or reproduction records from the verifier repository as evidence
is fine, while keeping subsection labels verifier-neutral (for example,
`Related documents:` rather than `Related teep documents:`) and keeping
teep-internal Go source and test links in `## Teep Status`.

Group by topic when there are many. Examples:

- **Source code:** GitHub links to specific files/functions analyzed
- **Standards:** IETF, PCI-SIG, DMTF specifications
- **Research:** Academic papers, whitepapers, security advisories
- **Documentation:** Provider docs, attestation guides -->

---

## Teep Status

<!--
Current teep behavior in response to this gap: what factors are affected,
whether teep has a workaround, and what teep will enforce once the provider
fixes the gap. This section is for teep maintainers and reviewers, not for
the provider.

Keep `Teep Status` focused by linking to the right owning artifacts instead of
dumping everything inline:
- **Teep verifier defects and missing checks:** File them as issues in the
  teep issue tracker and link the issue from `Teep Status` (and from any
  verifier-neutral hazard phrase in `Remediation`). Put known verification
  defects prominently at the top of `Teep Status`, never buried inside
  fleet-result bullets.
- **Durable provider-specific implementation details:** Keep measurement pin
  lists, Go symbols, TOML overrides, and provider boundary policies in the
  owning provider doc under `docs/providers/` (or `docs/measurement_allowlists.md`)
  and link them from `Teep Status` rather than duplicating them verbatim.

For reports with 4 or more gaps (or multi-provider assessments), lead with a
compact summary table (for example, `Gap | Current Teep Behavior | Limitation /
Next Step`) and link to other gap documents by heading anchor rather than
numeric item indices. When relocated details (such as dated fleet results or
operational guardrails) exceed ~5 lines, use cleanly labeled bullets or a `###`
subsection rather than compressing them into a dense paragraph or dropping
guardrails.
-->
