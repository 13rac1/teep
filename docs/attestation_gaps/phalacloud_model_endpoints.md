# Phala Cloud Model Endpoints: No Endpoint Field in the Model List

Phala Cloud's model list does not state which API endpoint each model serves,
so an independent verifier cannot determine which request shape to send when
probing non-chat models for working end-to-end encryption before use. Live chat
requests remain encrypted to the attested key, but pre-use verification cannot
confirm end-to-end encryption for four non-chat models without a hardcoded
exception list.

## The Problem

An independent client or auditor that checks a Phala Cloud model before sending
real traffic must send a synthetic probe request to confirm that end-to-end
encryption works. Phala Cloud's model list publishes each model's input and
output modalities, pricing metadata, and a free-text description, but omits the
API endpoint path that the model accepts. For one non-chat model, only the
free-text description names the served endpoint. Because models without chat
completions answer a chat request with an error, a verifier cannot infer a
valid probe request from Phala Cloud's model list.

Users still keep end-to-end encryption and signed response verification on live
chat requests. For non-chat endpoints that the gateway's end-to-end encryption
does not cover, a client that enforces end-to-end encryption refuses to send
requests.

## Impact

This gap does not expose live inference requests in plaintext. Live chat
requests remain encrypted to the attested gateway key with signed response
verification, and a client enforcing end-to-end encryption refuses to send
requests to non-chat endpoints that end-to-end encryption does not cover.

### Operational Impact

- **Unverified pre-use encryption for non-chat models:** Independent verifiers
  and auditors cannot test end-to-end encryption or response receipts on
  non-chat models before production traffic arrives. If end-to-end encryption
  expands to non-chat endpoints, clients will not detect a misconfigured
  backend or broken encryption path until a live request fails.
- **Fragile client-side exception lists:** Because the model list omits endpoint
  paths, clients must infer endpoints from modalities, pricing keys, or
  free-text descriptions, or maintain hardcoded per-model exception lists. Any
  new non-chat model that Phala Cloud adds fails pre-use chat probes until
  clients update their exception lists.
- **Free-text endpoint discovery:** One listed model names its non-standard
  endpoint only inside its free-text description, which is not a
  machine-readable API contract and can break automated discovery whenever the
  description changes.

---

## Technical Background

Phala Cloud's model list returns `input_modalities`, `output_modalities`,
`pricing`, and a `description` for each model, but includes no endpoint field.

To verify that a model's attested key decrypts live traffic before use, an
independent verifier sends a synthetic encrypted request (typically a streaming
chat completion using E2EE v2) and confirms that the model returns encrypted
fields that decrypt under the attested key along with a verifiable response
receipt.

---

## Detailed Gap Analysis

Phala Cloud's model list on 2026-11-14 contained four models whose output
modality is not text:

| Model | Modalities in the model list | Endpoint kind (inferred from modalities for three of four models) |
| --- | --- | --- |
| `black-forest-labs/flux.2-klein-4b` | text → image | image generation |
| `openai/whisper-large-v3` | audio → transcription | audio transcription |
| `mistralai/voxtral-small-24b-2507` | audio → transcription | audio transcription |
| `jaredpalmer/kev-4b` | text → decisions | `/v1/systemone` (named in the description) |

On 2026-11-14, sending a chat completion probe to `jaredpalmer/kev-4b` returned
`"upstream returned HTTP 404: no route available for model jaredpalmer/kev-4b"`.
No chat probe reached the other three models during that observation (two
lacked verifiable gateway session evidence, and one produced no report).

None of the four models declare a machine-readable endpoint path in the model
list. Only their modalities, pricing keys, and—for `jaredpalmer/kev-4b`—the
free-text `description` indicate which endpoint each model serves. NEAR's model
list has the same API-discovery omission (see
[NEAR Model Endpoints: No Endpoint in the Model List](near_model_endpoints.md)).

---

## Remediation

- **Publish served endpoints in the model list:** Phala Cloud should add an
  `endpoints` field (listing the served API path or paths) to each model entry
  in its model list, including non-standard routes such as `/v1/systemone` (for
  a deployed precedent, see Tinfoil's `endpoints` field in
  [Tinfoil provider support: models the probe does not cover](../providers/tinfoil/tinfoil_support.md#models-the-probe-does-not-cover)).
- **Probe non-chat models on their declared endpoints:** Once the model list
  declares each model's served endpoints and E2EE v2 covers those endpoints, a
  pre-use verifier can send an encrypted probe matching each model's declared
  endpoint instead of sending a chat completion to every model.

---

## References

- [Phala Cloud provider support: known limitations](../providers/phalacloud/phalacloud_support.md#known-limitations)
- [Tinfoil provider support: models the probe does not cover](../providers/tinfoil/tinfoil_support.md#models-the-probe-does-not-cover)
- [NEAR Model Endpoints: No Endpoint in the Model List](near_model_endpoints.md)

---

## Teep Status

`teep verify` sends no chat probe to the four models listed in `unprobedKinds`
([`internal/provider/phalacloud/kinds.go`](../../internal/provider/phalacloud/kinds.go))
with either proxy E2EE setting (see
[Phala Cloud provider support: known limitations](../providers/phalacloud/phalacloud_support.md#known-limitations)).
When the report does not block, teep logs a warning and three factors stay skipped
without blocking: `e2ee_usable`, which the policy allows to fail, gets the
detail `"not probed: the model serves <kind>; the verify probe sends a chat
completion"`. Both `aci_receipt_verified` (enforced) and
`aci_request_transformation_verified` (allowed to fail) get the detail
`"no probe: the model serves <kind>; …"`. A blocked report gets no probe either
and keeps its own details: `e2ee_usable` reads `"E2EE configured; pending live
test"` and `aci_receipt_verified` reads `"no probe: the report blocks inference
requests"`.

Two runs of `teep verify` on 2026-11-14 tested these models. In the first run,
made before teep skipped the probe for them, `jaredpalmer/kev-4b` received the
chat probe and returned HTTP 404; in the second run, `jaredpalmer/kev-4b`
received the `"not probed"` details. In both runs, `aci_session_verified`
blocked the reports of `black-forest-labs/flux.2-klein-4b` and
`openai/whisper-large-v3` because teep does not verify the evidence of their
gateway session, so neither received a probe. Neither run produced a report for
`mistralai/voxtral-small-24b-2507`.

Because `e2ee_usable` is allowed to fail, a failed probe would not block
either. An eligible model outside `unprobedKinds` receives the chat probe, so a new
model without chat completions fails `e2ee_usable` and is reported.

`teep serve` routes only chat completions and embeddings for Phala Cloud and
refuses embeddings while E2EE is enabled. It has no Phala Cloud path for image
generation, audio transcription, or `/v1/systemone`, so no live request
confirms the encryption of these four models.

**Next step:** Tracked in [#269](https://github.com/13rac1/teep/issues/269). Once Phala Cloud publishes served endpoints in its model list and E2EE v2 covers those endpoints, teep will probe each non-chat model on an
endpoint that it serves.
