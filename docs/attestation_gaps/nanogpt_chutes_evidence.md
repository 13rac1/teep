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
backend machine handles a given request. Routing traffic through a TLS-terminating relay consolidates billing, routing,
and standard API compatibility across multiple upstream providers at one
intermediary, at the cost of leaving customer prompts in plaintext at an
unattested relay and preventing independent clients from verifying that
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
  - Without each machine's encryption public key, the client cannot verify that
    the hardware quote or the GPU attestation report binds the client's
    challenge nonce.
  - The signed evidence wrapper echoes the request nonce under a signature
    verifiable against the entry's quote-bound TLS certificate public key, but
    verifying that wrapper still does not bind the hardware quote's nonce hash
    or the GPU attestation nonce without the machine's encryption public key.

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

When NanoGPT relays Chutes's `/chutes/{chute}/evidence?nonce=<hex>` response
without the `/e2e/instances/{chute}` instance list, the response structure has
the following properties (matching `chutes.ParseEvidence` and the Chutes
evidence schema in
[`chutesai/chutes-api/api/server/schemas.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/schemas.py#L68-L75)):

- The top-level members are `evidence`, `excluded_instance_ids`, and
  `failed_instance_ids`. Each entry in `evidence` has `attested_body`,
  `certificate`, `gpu_evidence`, `instance_id`, `quote`, `signature`, and
  `tee_type`.
- No member carries an `e2e_pubkey`, and no instance list is relayed.
- Each quote is a TDX v4 quote where `REPORTDATA[0:32]` is the SPDM requester
  nonce of the GPU evidence (`SHA256(nonce_hex || e2e_pubkey)` rather than
  `SHA256(nonce_hex)`), and `REPORTDATA[32:64]` is the SHA-256 of the SPKI of
  the entry's certificate (CN `attestation-service`, issued by
  `O=chutes, OU=sek8s, CN=sek8s-vm-root-ca`).
- Each `attested_body` states the nonce of the request. In
  [`chutesai/chutes-api/api/server/schemas.py`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/schemas.py#L68-L75)
  (`TeeInstanceEvidence`), `signature` is an RSA-PKCS1v15-SHA256 signature of
  `attested_body` signed with the host TLS private key and verifiable against
  the entry's quote-bound `certificate` public key (bound in
  `REPORTDATA[32:64]` per
  [`api/instance/util.py:1120`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/instance/util.py#L1120)
  and
  [`api/server/util.py:666-670`](https://github.com/chutesai/chutes-api/blob/3b5609f42f84e29dea374382ef1fa95b0fda329c/api/server/util.py#L666-L670)).
  Verifying `signature` and `attested_body` still does not allow verifying
  `REPORTDATA[0:32]` or the GPU SPDM requester nonce without `e2e_pubkey`.
- Any instance IDs in `failed_instance_ids` or `excluded_instance_ids` have no
  corresponding entry in `evidence`.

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

---

## Teep Status

- **Parsing and bounds:** `formatdetect` detects the response as the Chutes
  format, and `nanogpt.parseChutesEvidence` parses it with
  [`chutes.ParseEvidence`](../../internal/provider/chutes/chutes.go). Every
  entry must pass the checks of the Chutes attested-session path, and the
  instance ids must be unique across `evidence`, `failed_instance_ids`, and
  `excluded_instance_ids`. teep's NanoGPT client reads at most 8 MiB of any
  attestation response and accepts at most 64 instances. teep does not yet
  verify `signature` over `attested_body`, logs a non-empty
  `failed_instance_ids` or `excluded_instance_ids` list at warn level, and does
  not refuse the response. teep reports the first instance, with no signing
  key.
- **Factor behavior on a Chutes-evidence response without `e2e_pubkey`:**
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
  - **Report header:** teep evaluates the first valid instance entry from the
    relayed `evidence` list (`Candidates: 1/<N> evaluated`).
- **Next steps:** When NanoGPT relays the instance list, teep can check the
  nonce binding of each instance with
  [`chutes.ReportDataVerifier`](../../internal/provider/chutes/reportdata.go). When
  NanoGPT names the serving instance and lets clients encrypt requests to
  it, teep can bind each request to one attested instance.
