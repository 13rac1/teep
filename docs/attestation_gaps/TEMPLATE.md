<!-- REVIEW: before approval, the reviewer checks each statement about teep
in the code, with file and function, and each statement about a provider at
the commit or dated capture that the document cites. A statement without a
source that a reviewer can check does not go in. -->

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
client runs every check available today. Use 1-2 short paragraphs, or a short
lead paragraph followed by one concise bullet per gap when a document covers
multiple gaps. For multi-gap or long reports, an optional summary table (for
example, `Gap | Risk | Remediation`, with an optional `Category` or `Timeline`
column for 5+ gaps, or a provider-comparison table for multi-provider
shared-architecture assessments) lets a product manager or engineer scan the
whole report before reading the technical sections. When remediation has
mutually exclusive paths, reflect both paths concisely in the remediation
column rather than forcing a single remediation per row. When a summary table
is present, keep the closing "what a user still keeps" note optional or to 1-2
short high-level sentences; leave per-gap controls to Current controls and Control gap in
Impact below. Do not open with a merged list of attackers; per-gap attacker
scenarios belong in Impact below.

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
to do. -->

## Impact

<!-- Concrete risks. Distinguish security impact from operational impact.

Open with a 1-sentence lead-in under `## Impact` so the five fields read
clearly without guesswork (for example: "Each gap below identifies what is
exposed, who can exploit it, how the attack works, what limits the attack
today, and where current controls fall short.").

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
sentence. When multiple gaps share the same downstream compromise,
cross-reference the shared outcome concisely in **Exposure** instead of
repeating identical lines verbatim. Avoid trailing summary paragraphs below the
five bullets when **Control gap** already states the missing property.
Secondary security exposures that do not merit a full top-level gap may be
noted as a short bullet in this section rather than under Operational Impact.

Operational impact items do not need an attacker block; write them as concise
bullets under an Operational Impact subsection.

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
  (dstack_integrity.md: "TDX in One Page", "Full Dstack TDX Authentication")
- The provider's TEE architecture and request flow
  (gpu_cpu_binding.md: "Architecture" with a CPU ↔ GPU trust/binding diagram)
- Protocol mechanics relevant to the gap (key exchange, attestation evidence
  format, event log structure)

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
them here to establish context, then analyze the trust implications in
Detailed Gap Analysis. -->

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
  and keep paragraphs concise (~4-6 lines).
- For reports with 5 or more gaps of uneven severity, group gaps by theme or
  severity tier rather than listing them in one flat sequence.
- In specification audits, place relevant section numbers in a 1-line
  `**Spec basis:** §...` line per gap rather than packing many `§` citations
  into prose paragraphs.
- Separate provider or protocol gaps from verifier implementation gaps; keep
  teep-specific TODOs and workarounds in Teep Status rather than mixing them
  into a flat provider-gap list.

Subsection as needed. Examples from existing reports:
- "Server Source Code Analysis" with per-component breakdowns
- "Gateway: Partial Header Forwarding" — pinpointing which handlers omit
  required logic

-->

---

## Remediation

<!-- What the provider should change to close the gap. This is where solution
approaches, fix designs, and alternative implementation strategies belong.

Match the structure of this section to how the changes relate to each other:

- **Single fix:** Describe the concrete change directly: reference source
  files, API fields, protocol extensions, or configuration changes.
- **Independent or complementary fixes:** When a report covers multiple gaps or
  a baseline change that combines with other fixes, give each change its own
  named subsection (for example, grouped by gap, or a Baseline subsection plus
  targeted fixes). Do not call non-exclusive fixes "Options".
- **Mutually exclusive architectural paths:** When multiple competing designs
  solve the same gap with different trade-offs, present only those competing
  designs as alternatives (for example, "Path A" and "Path B", or "Alternative
  Approaches") with their trade-offs, provider-side and verifier-side
  requirements, and residual risks.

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
as upstream repositories change. This section should list all such links used
in the document. Related gap documents and provider docs listed here should
also be linked inline in the body where relevant rather than buried only in
References.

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

For reports with 4 or more gaps (or multi-provider assessments), prefer a
compact summary table (for example, `Gap | Current Teep Behavior | Limitation /
Next Step`) over long prose bullets, and link to other gap documents by heading
anchor rather than numeric item indices.
-->
