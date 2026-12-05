# NanoGPT Chutes Evidence: No Nonce Binding, No Serving Instance

For some Chutes-backed models, NanoGPT relays hardware attestation evidence
without the per-instance encryption keys needed to verify request freshness
or bind inference traffic to an attested machine. A client cannot confirm
that the evidence is current or that any listed machine actually serves its
prompts.

## The Problem

Chutes separates its attestation data across two endpoints: an instance list
that publishes each machine's end-to-end encryption key, and an evidence
endpoint that returns hardware quotes and GPU evidence for every machine
running a model. Each machine binds its encryption key together with the
client's challenge nonce inside its hardware quote and GPU evidence. NanoGPT relays only the evidence response and omits the instance list, and it
routes inference requests over its own TLS connection without identifying which
backend machine handles a given request. Terminating TLS at the relay
simplifies unified billing, routing, and standard API compatibility across
multiple upstream providers, but it leaves customer prompts in plaintext at an
unattested intermediary and prevents independent clients from verifying that
requests reach an attested backend; forwarding the per-instance encryption keys
and routing client-encrypted payloads preserves centralized routing and billing
without exposing plaintext to the relay.

This architecture leaves two gaps:

- **No verifiable freshness:** Without each machine's encryption key, a
  client cannot reconstruct the hashed challenge inside the hardware quotes
  or GPU evidence, so it cannot verify that the machines generated the
  evidence for its request.
- **No serving-instance binding:** The response lists every machine assigned
  to the model, but nothing binds the client's request to any listed machine
  or encrypts prompts to that machine's key.

A client that runs every check available today still learns that the listed
machines ran genuine, non-debug confidential-computing hardware at some
point in the past. It does not learn that the evidence is fresh or that any
listed machine processes its prompts.

## Impact

Each gap below identifies what is exposed, who can exploit it, how the
attack works, what limits the attack today, and where current controls fall
short.

### Gap 1: The evidence is not bound to the request

- **Exposure:** Stale hardware attestation appears current, hiding machines
  that have changed configuration, been replaced, or stopped running.
- **Attacker:** The NanoGPT relay, or anyone who holds an earlier evidence
  response for the model.
- **Attack:** Answer a new attestation request with an evidence response
  captured from an earlier request.
- **Current controls:** Hardware signatures and certificate chains prove
  that the listed machines ran genuine, non-debug confidential-computing
  hardware when those machines produced the evidence.
- **Control gap:**
  - Without each machine's encryption key, the client cannot verify that the
    hardware quote or GPU evidence binds the client's challenge nonce.
  - The nonce echoed in the response body uses an unpublished signing key,
    so the client cannot verify it independently.

### Gap 2: Nothing names the machine that serves the request

- **Exposure:** Prompts and model responses, which the relay or an
  unattested backend machine can read or alter.
- **Attacker:** The NanoGPT relay, or the operator of a backend machine not
  covered by the attestation evidence.
- **Attack:** Route the client's inference request to a machine absent from
  the evidence list, such as a machine reported as failed, or inspect
  traffic at the relay.
- **Current controls:** TLS protects traffic in transit between the client
  and the NanoGPT relay.
- **Control gap:**
  - No attestation binds the relay's TLS key, and no response identifies
    which backend machine receives the request.
  - Clients cannot encrypt requests end-to-end to an attested machine's
    public key, so they cannot prevent interception at the relay or routing
    to an unattested machine.

### Operational Impact

- **Fail-closed clients must block affected models:** Any client that
  enforces request-bound freshness and end-to-end key binding must reject
  inference requests to NanoGPT's Chutes-backed TEE models, making those
  models unavailable through NanoGPT until the relay forwards the missing
  binding data.

---

## Technical Background

Chutes runs each model on a set of instances. Each instance is a TDX
virtual machine with one or more NVIDIA GPUs, and holds an ML-KEM-768 key
for end-to-end encryption. The Chutes API publishes two documents for a
model:

- The instance list (`/e2e/instances/{chute}`): each instance id with its
  `e2e_pubkey`.
- The evidence response (`/chutes/{chute}/evidence?nonce=<hex>`): for each
  instance, its TDX quote, its GPU evidence, a TLS certificate, and an
  `attested_body` with a `signature`. The response also has
  `failed_instance_ids` and `excluded_instance_ids`.

Each quote binds the client nonce and the instance key:

```
REPORTDATA[0:32]  = SHA256(nonce_hex + e2e_pubkey_base64)
REPORTDATA[32:64] = SHA256(SPKI DER of the entry's certificate)
```

The GPU evidence answers the same value, `REPORTDATA[0:32]`, as its SPDM
requester nonce. A client that has both documents computes the first half
from its nonce and the key in the instance list, and so checks that the
quote and the GPU evidence are fresh and bound to that key. The full
Chutes model is in [Chutes/sek8s Integrity Chain](sek8s_integrity.md).

NanoGPT answers `GET /v1/tee/attestation?model=<model>&nonce=<hex>` for
these models with the evidence response alone (see
[NanoGPT provider support](../providers/nanogpt/nanogpt_support.md)).

---

## Detailed Gap Analysis

### What the relayed responses show

On 2026-11-12, 10 of the 20 NanoGPT TEE models answered with the Chutes
evidence response. For each of the 10:

- The top-level members were exactly `evidence`, `excluded_instance_ids`
  and `failed_instance_ids`. Each entry had exactly `attested_body`,
  `certificate`, `gpu_evidence`, `instance_id`, `quote`, `signature` and
  `tee_type`.
- The response listed 4 to 43 instances, with no instance id twice. The
  bodies were 281,412 to 2,956,002 bytes.
- No member carried an `e2e_pubkey`, and no instance list was relayed.
- In the entries checked, the quote was a TDX v4 quote. `REPORTDATA[0:32]`
  was the SPDM requester nonce of the GPU evidence, and was not
  `SHA256(nonce_hex)`. `REPORTDATA[32:64]` was the SHA-256 of the SPKI of
  the entry's certificate (CN `attestation-service`, issued by
  `O=chutes, OU=sek8s, CN=sek8s-vm-root-ca`). More than one instance had
  the same certificate.
- Each `attested_body` stated the nonce of the request. Its `signature` is
  made under a key that Chutes does not publish, so a client cannot verify
  it: the stated nonce is an assertion of the provider.
- `excluded_instance_ids` was empty in all 10 responses.
  `failed_instance_ids` was empty in 9 and held 2 ids in one response; the
  2 ids had no entry in `evidence`.

On 2026-11-14, in the last of three capture runs that day, the same 10
models answered in this format. No response carried an `e2e_pubkey`. The
responses listed 5 to 41 instances, and the bodies were 609,673 to
2,463,332 bytes. `failed_instance_ids` and `excluded_instance_ids` were
empty in all 10.

The meaning of `failed_instance_ids` and `excluded_instance_ids` is not
documented. Their names suggest instances whose evidence could not be
collected, and instances left out of the evidence.

### Consequences

- Without `e2e_pubkey`, a client cannot compute the preimage of
  `REPORTDATA[0:32]`. No quote and no GPU evidence in the response can be
  shown to bind the client nonce (Gap 1).
- The response lists every instance of the model and names none as the
  one that serves the request. The request goes to NanoGPT over TLS, and
  no attestation binds the TLS key of `nano-gpt.com` or names the instance
  that NanoGPT forwards to (Gap 2).

---

## Remediation

Two changes close the gaps. Each one alone leaves the other gap open.

- **Relay the instance list.** Return the instance id and `e2e_pubkey` of
  each instance in the evidence, from the same fetch as the evidence. A
  client then checks `REPORTDATA[0:32]` and the GPU requester nonce of
  each instance against its own nonce (closes Gap 1).
- **Name the serving instance and encrypt to it.** State which instance
  serves the request, and let the client encrypt the request to that
  instance's `e2e_pubkey`, as the direct Chutes API does. Only the
  attested instance can then read the request (closes Gap 2).

---

## References

- [Chutes/sek8s Integrity Chain](sek8s_integrity.md): the Chutes
  attestation model and its REPORTDATA binding.
- [NanoGPT provider support](../providers/nanogpt/nanogpt_support.md):
  NanoGPT routing and the formats it relays.
- [`chutes.ParseEvidence`](../../internal/provider/chutes/chutes.go) and
  [`chutes.ReportDataVerifier`](../../internal/provider/chutes/reportdata.go).

---

## Teep Status

- **Parsing and bounds:** `formatdetect` detects the response as the Chutes
  format, and `nanogpt.parseChutesEvidence` parses it with
  `chutes.ParseEvidence`. Every entry must pass the checks of the Chutes
  attested-session path, and the instance ids must be unique across
  `evidence`, `failed_instance_ids`, and `excluded_instance_ids`. teep's
  NanoGPT client reads at most 8 MiB of any attestation response and accepts at
  most 64 instances. teep logs a non-empty `failed_instance_ids` or
  `excluded_instance_ids` list at warn level and does not refuse the
  response. teep reports the first instance, with no signing key.
- **Factor behavior (offline re-verification of `TEE/qwen3.6-27b` captured
  on 2026-11-12 and 2026-11-14):**
  - **Pass:** `tee_quote_signature`, `tee_cert_chain`, and
    `tee_debug_disabled` pass for the first instance; `nvidia_payload_present`
    passes because the response holds GPU evidence.
  - **Fail (enforced — blocks requests):** `signing_key_present`
    ("signing_key field absent from attestation response"), `e2ee_capable`
    ("enclave public key absent"), and `nvidia_claims` ("NVIDIA evidence was
    not verified; claims not checked"). Because all three stay enforced,
    teep blocks NanoGPT Chutes-evidence models.
  - **Fail (allowed):** `nonce_match` ("nonce stated in an unverified body;
    no quote binds it"), `tee_reportdata_binding` ("enclave public key
    absent; REPORTDATA binding cannot be verified"), `nvidia_signature`
    ("NVIDIA evidence was not verified: GPU requester nonce: e2e_pubkey
    absent from attestation response"), and `nvidia_nonce_client_bound`
    (because the GPU evidence did not verify).
  - **Report header:** `Candidates: 1/6 evaluated` for the 2026-11-12
    capture (6 instances) and `Candidates: 1/13 evaluated` for the
    2026-11-14 capture (13 instances).
- **Next steps:** When NanoGPT relays the instance list, teep can check the
  nonce binding of each instance with `chutes.ReportDataVerifier`. When
  NanoGPT names the serving instance and lets clients encrypt requests to
  it, teep can bind each request to one attested instance.
