# NEAR Model Endpoints: No Endpoint in the Model List

NEAR's model list does not state which API endpoint each model serves, so an
independent verifier cannot determine which request shape to send when probing
non-chat models for working end-to-end encryption before use. Live inference
requests to supported endpoints remain encrypted to the attested key, but
pre-use verification cannot confirm end-to-end encryption for five non-chat
models without a hardcoded exception list.

## The Problem

An independent client or auditor that checks a NEAR model before sending real
traffic must send a synthetic probe request to confirm that end-to-end
encryption works. NEAR's model list publishes each model's input and output
modalities, but omits the API endpoint path that the model accepts. For two
non-chat models, the listed modalities match chat models (text to text), and one
listed model serves an endpoint that NEAR does not document. NEAR's
direct-routing endpoint list maps models to hostnames rather than API paths. As
a result, a verifier cannot infer a valid probe request from NEAR's discovery
APIs.

Users still keep end-to-end encryption on live requests to supported endpoints.
For embeddings, reranking, and image generation models, a client encrypts each
live request to the model's attested key and fails closed if decryption fails.
For endpoints that NEAR does not encrypt end to end, such as audio transcription
and privacy endpoints, a client that enforces end-to-end encryption refuses to
send requests.

## Impact

This gap does not expose live inference requests in plaintext. Live requests to
supported non-chat endpoints (embeddings, reranking, and image generation)
remain encrypted to the attested key, and a client enforcing end-to-end
encryption refuses to send requests to endpoints NEAR does not encrypt end to
end.

### Operational Impact

- **Unverified pre-use encryption for non-chat models:** Independent verifiers
  and auditors cannot test end-to-end encryption on non-chat models before
  production traffic arrives. Clients do not detect a misconfigured backend or
  broken encryption path until a live request fails.
- **Fragile client-side exception lists:** Because the model list omits endpoint
  paths and assigns text-to-text modalities to non-chat models, clients must
  hardcode per-model exceptions or guess endpoints from model names. Any new
  non-chat model that NEAR adds fails pre-use chat probes until clients update
  their exception lists.
- **Undocumented model surface:** One listed privacy-filtering model serves no
  documented endpoint, preventing clients and auditors from determining how to
  invoke it or whether it supports end-to-end encryption.

---

## Technical Background

NEAR's model list (`cloud-api.near.ai/v1/models`) returns
`architecture.inputModalities`, `architecture.outputModalities`, and
`supported_features` for each model, but includes no endpoint field.
NearDirect's endpoint list (`completions.near.ai/endpoints`) maps each model to
a host, not to an API endpoint path.

To verify that a model's attested key decrypts live traffic before use, an
independent verifier sends a synthetic encrypted request (typically a streaming
chat completion) and confirms that the model returns encrypted fields that
decrypt under the attested key.

---

## Detailed Gap Analysis

On 2026-11-14, NEAR answered a chat completion test request for five non-chat
models as follows:

| Model | Kinds in the model list | Endpoint | NearCloud | NearDirect |
| --- | --- | --- | --- | --- |
| `black-forest-labs/FLUX.2-klein-4B` | text → image | image generation | 502 | 500 |
| `Qwen/Qwen3-Embedding-0.6B` | text → embedding | embeddings | 400 | 404 |
| `Qwen/Qwen3-Reranker-0.6B` | text → text | reranking | 400 | 404 |
| `openai/whisper-large-v3` | audio → text | audio transcription | 400 | 404 |
| `openai/privacy-filter` | text → text | not documented | 400 | 404 |

Each NearCloud HTTP 400 response returned `"Provider failed for model '…':
Upstream request failed"`, with type `invalid_request_error` and param `model`.
`black-forest-labs/FLUX.2-klein-4B` returned `"model currently unavailable"`.

`Qwen/Qwen3-Reranker-0.6B` and `openai/privacy-filter` declare the same
modalities as chat models (`text → text`). Only their empty
`supported_features` array and their model names distinguish them from chat
models, which is not a stable API contract.

Of these five models, NEAR encrypts embeddings, reranking, and image generation
end to end, and does not encrypt audio transcription or privacy endpoints end to
end (see [API support: NEAR endpoints and encryption](../api_support.md#e2ee-support-matrix)).

---

## Remediation

- **Publish served endpoints in `/v1/models`:** NEAR should add an `endpoints`
  field (listing the served API path or paths) to each model entry returned by
  `cloud-api.near.ai/v1/models`.
- **Document `openai/privacy-filter`:** NEAR should document the endpoint that
  `openai/privacy-filter` serves and include that path in its `/v1/models`
  entry.
- **Probe non-chat models on their declared endpoints:** Once the model list
  declares each model's served endpoints, a pre-use verifier can send an
  encrypted probe matching the declared endpoint for endpoints that support
  end-to-end encryption (embeddings, reranking, and image generation), and skip
  or refuse endpoints that NEAR does not encrypt end to end until NEAR adds
  end-to-end encryption for them.

---

## References

- [Models the probe does not cover](../providers/near/near_attestation.md#models-the-probe-does-not-cover)
- [API support: NEAR endpoints and encryption](../api_support.md#e2ee-support-matrix)
- [The model list in teep](../../internal/provider/nearroute/kinds.go)

---

## Teep Status

`teep verify` sends no chat test request to the five models listed in
`unprobedKinds`
([`internal/provider/nearroute/kinds.go`](../../internal/provider/nearroute/kinds.go))
and logs a warning (see
[Models the probe does not cover](../providers/near/near_attestation.md#models-the-probe-does-not-cover)).
`e2ee_usable` stays skipped, enforced, and not probed, with the detail `"not
probed: the model serves <kind>; the verify probe sends a chat completion"`. It
counts as skipped and does not block. Any model not in `unprobedKinds` receives
the chat test request, so a new non-chat model fails `e2ee_usable` (which is
enforced) and teep blocks that model.

In `teep serve`, a real embeddings, reranking, or image generation request
confirms `e2ee_usable` for those three models, as for any other model; if the
first real request fails decryption, `teep serve` blocks the model. NEAR does
not encrypt audio transcription or the privacy endpoints end to end; while
encryption is on, `teep serve` refuses those endpoints, so the other two models
cannot be used with encryption.

**Next step:** Tracked in [#269](https://github.com/13rac1/teep/issues/269). Once NEAR publishes served endpoints in `/v1/models` (or via a `--endpoint` probe override in `teep verify`), teep will probe the embeddings, reranking, and image generation models on the endpoints each serves, using the encryption that teep already applies to those endpoints. Teep has nothing to probe for `openai/whisper-large-v3` and `openai/privacy-filter` until NEAR encrypts their endpoints end to end.
