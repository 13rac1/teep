# Plan: Tinfoil-Specific Endpoints

- **Status:** Pending pre-implementation design review (not started)
- **Plan path:** `docs/plans/tinfoil_endpoints.md`
- **Working branch:** TBD (record when implementation branch is created)
- **Starting baseline SHA:** TBD (record `main` SHA when implementation begins; `main` at last workflow update: `daac6ae1`)
- **Workflow references:** [AGENTS.md](../../AGENTS.md), [docs/workflows/planning.md](../workflows/planning.md), [docs/workflows/review.md](../workflows/review.md)
- **Scope:** Add Tinfoil-specific `/v1/convert/file` (multipart EHBP) and `/v1/realtime` (WebSocket over attested TLS/SPKI) proxy endpoints.
- **Preserved security invariants:** Fail closed on unsupported modes, missing/invalid EHBP response nonces, missing/invalid WebSocket auth or model parameters, and attestation or SPKI mismatches; preserve exact multipart framing under EHBP; report `e2ee_usable` as `Skip` on `/v1/realtime` without claiming a second encryption layer (see [AGENTS.md](../../AGENTS.md)).
- **Owning documentation:** `docs/providers/tinfoil/tinfoil_support.md`, `docs/api_support.md`, `docs/transport/`, and `README.md`.
- **Cross-plan conflict check:** `docs/plans/supply_chain_caching.md`, `docs/plans/phalacloud-tinfoil-support.md`, and `docs/plans/mapleai_support.md` touch `internal/provider/tinfoil` and `internal/proxy`. Reconcile against current `main` (including PR #203 disabling `tinfoil_v3_direct` by default) before editing shared packages.

## Agent handoff protocol

An incoming agent must be able to resume this plan from Git and this file alone:

1. **Reconcile checkout with this plan (read-only first):**
   ```sh
   git status
   git branch --show-current
   git log --oneline <starting-baseline-SHA>..HEAD
   ```
2. **Skip completed work:** Skip any row in `### Execution checkpoints` marked `Done` whose recorded commit SHA and validation/review evidence match the checkout. Reopen any row invalidated by later changes.
3. **Validation commands:**
   - Before every code commit: `make check`.
   - Focused tests while iterating: `go test -race ./internal/provider/tinfoil/... ./internal/proxy/... ./internal/e2ee/...`.
   - Plan completion: `make integration` and `make reports` (with `TINFOIL_API_KEY` and `TEEP_LIVE_TESTS=1` where live tests apply).
   - Documentation and cleanup verification: `git diff --check`.
4. **In-place progress discipline:** Update rows in `### Execution checkpoints` in place (`Pending`, `In progress`, `Blocked`, `Done`). Prune resolved items from `#### Open findings and next action`. Follow [docs/workflows/planning.md](../workflows/planning.md) and [docs/workflows/review.md](../workflows/review.md) for per-commit reviews, unsquashed `--fixup` tracking until the final integration boundary, reviewer diversity, and completed-plan cleanup.

### Execution checkpoints

| Phase or item | Target | Commit or ref | Validation | Review | Status |
| --- | --- | --- | --- | --- | --- |
| Pre-implementation design review | `/v1/convert/file` and `/v1/realtime` design vs. current `main` | — | N/A (design) | Pending | Pending |
| Phase 1 | `/v1/convert/file` multipart EHBP endpoint + tests + docs | — | `make check` | Pending | Pending |
| Phase 2 | `/v1/realtime` WebSocket endpoint (attested TLS/SPKI) + tests + docs | — | `make check`, `make integration` | Pending | Pending |
| Final Integration Boundary | Phases 1–2 (`git diff <base>..HEAD` as one unit) + full fixup set | — | `make check`, `make integration`, `make reports` | Pending | Pending |
| Completed-plan cleanup & final plan-free review | Verify owning docs, delete plan, review `git diff <base>..HEAD` | — | `git diff --check` | Pending | Pending |

#### Open findings and next action

- Next action: Create the implementation branch from `main`, record the working branch and starting baseline SHA above, reconcile `tinfoil_v3_direct` status on `main`, and run the independent pre-implementation design review before starting `Phase 1`.

Extracted from `tinfoil_support.md`. These are Tinfoil-proprietary API
surfaces that no other provider implements. They can be added after the
core Tinfoil proxy and verification support is complete.

## Phase 1: `/v1/convert/file` (Document/File Conversion)

- **Affected packages:** `internal/proxy/`, `internal/provider/tinfoil/`, `internal/e2ee/`
- **Owning docs updated in Phase 1:** `docs/providers/tinfoil/tinfoil_support.md`, `docs/api_support.md`, `README.md`

Tinfoil's `doc-upload` model converts documents (PDF, etc.) to
text/vision tokens for use by inference models.

### Request format
- Method: `POST`
- Content-Type: `multipart/form-data`
- Multipart fields:
   - `files`: one or more uploaded file parts
   - `to_format`: set to `md` for markdown extraction compatibility
- Query parameter: optional `mode` in `{text, vision, images, raw, vlm}`
- Model routing:
   - cloud: model `doc-upload` required in request
   - direct: resolve `doc-upload` enclave domain when available

### Response format (successful)
- JSON object with `document` payload containing:
   - `md_content` (string)
   - `pages` (array of page objects)
      - `page` (number)
      - `text` (string)
      - `image` (string; optional depending on mode)
      - `is_scanned` (boolean)

### Encryption
- Request and response bodies are EHBP-protected (non-empty body exchange).
- Preserve multipart framing and part headers exactly across EHBP
  encryption/decryption; do not normalize or re-order multipart parts.
- Missing/invalid EHBP response nonce is fail-closed.

### Tests
- Verify multipart file upload behavior and mode query handling.
- Verify EHBP body encryption and response authentication.
- Unsupported conversion mode fails closed.
- Encrypted conversion request missing `Ehbp-Response-Nonce` fails closed.
- (direct) Verify routing to `doc-upload` enclave domain when available.
- (direct) Fails closed when doc-upload enclave is unavailable or
  attestation fails.

---

## Phase 2: `/v1/realtime` (WebSocket)

- **Affected packages:** `internal/proxy/`, `internal/provider/tinfoil/`, `internal/tlsct/`
- **Owning docs updated in Phase 2:** `docs/providers/tinfoil/tinfoil_support.md`, `docs/api_support.md`, `docs/transport/`, `README.md`

OpenAI-compatible realtime API over WebSocket. Unlike all other inference
endpoints, WebSocket connections have no EHBP body-layer encryption —
confidentiality relies solely on attested TLS (SPKI pinning).

### Handshake/routing
- Transport: WebSocket over attested TLS (no EHBP framing).
- Model source:
   - model subdomain if present, else
   - required query parameter `?model=<name>`.
- Authentication:
   - preferred: `Authorization: Bearer <api-key>`
   - browser compatibility: websocket subprotocol
      `openai-insecure-api-key.<api-key>` when Authorization cannot be set.

### Message compatibility
- Proxy should transparently relay OpenAI-compatible realtime event frames.
- Do not rewrite event payload schemas except for strict security checks
  (attestation/TLS binding/auth).

### Security properties
- Confidentiality/integrity comes from attested TLS + SPKI binding.
- No EHBP headers, no EHBP decryptors.
- `e2ee_usable` emits `Skip` for this path — users should understand
  that `/v1/realtime` has no second encryption layer.

### Tests
- Verify attestation/SPKI before upgrade.
- Verify model routing via subdomain or `?model=` query.
- Verify browser subprotocol auth compatibility.
- Missing websocket model parameter fails with explicit error.
- Invalid websocket auth/subprotocol fails closed.
- (direct) Verify direct websocket connection to realtime-capable model
  enclave with attested TLS/SPKI binding.
- (direct) Fails closed on model/domain mismatch.

## Completion and Cleanup

- **Scope:** `Phases 1–2` examined together as `git diff <base>..HEAD` (including all unsquashed `--fixup` commits), satisfying the whole-changeset review loop when no subsequent non-plan edits occur per [docs/workflows/planning.md](../workflows/planning.md).
- **Required evidence:** Passing `make check`, `make integration` (`TINFOIL_API_KEY`, `TEEP_LIVE_TESTS=1` where live tests apply), `make reports`, `git diff --check`, and completed per-commit reviews.
- **Exit criteria:** Follow [docs/workflows/planning.md](../workflows/planning.md) and [docs/workflows/review.md](../workflows/review.md): integration-boundary review converges with zero unresolved material findings (under the 3-review-round limit); if any `--fixup` commits exist, squash them into their introducing phase commits, verify `git diff <pre-squash-HEAD> HEAD` is empty, rerun invalidated checks, and complete the post-squash review; after user review rounds, confirm all enduring contracts live in `docs/providers/tinfoil/tinfoil_support.md`, `docs/api_support.md`, `docs/transport/`, and `README.md`, delete this completed plan file from `docs/plans/`, and run a fresh final plan-free combined diff review.
