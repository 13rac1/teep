# Attestation Security Gaps

This directory contains reports that document current verifiability gaps in deployed private inference infrastructure.

The reports in this directory look machine generated because they are.

All report research and mitigation recommendations were carefully guided and reviewed by humans.

New reports should follow [TEMPLATE.md](TEMPLATE.md).

## Reports

- [ACI/1 Specification: Assurance Limits and Deployment Requirements](aci_specification.md)
- [Dstack Integrity Chain: In-Band Discovery Gap](dstack_integrity.md)
- [Dstack KMS Key Custody: Unverified Key-Release Authority and Shared Secrets](dstack_kms_key_custody.md)
- [NEAR Cloud Gateway Integrity: Direct Retirement, Gateway Plaintext, and Partial Backend Admission](near_gateway_integrity.md)
- [NEAR Image Provenance: Platform Digest Discovery Gap](near_image_provenance.md)
- [NEAR Model Endpoints: No Endpoint in the Model List](near_model_endpoints.md)
- [NEAR Compose-Manager Deployments Run Code That No Digest Names](near_compose_manager.md)
- [NearCloud E2EE: Gateway Header-Forwarding Gaps](e2ee_plaintext_gaps.md)
- [Hardware Attestation Binding Issues and Mitigations](gpu_cpu_binding.md)
- [Model Weight Authentication](model_weights.md)
- [Proof of Cloud Registry: JWT Validation Failure](poc_jwt_validation.md)
- [Chutes/sek8s Integrity Chain](sek8s_integrity.md)
- [Tinfoil Model Endpoints: Verify Probe Covers Chat Only](tinfoil_model_endpoints.md)
- [Phala Cloud Model Endpoints: No Endpoint Field in the Model List](phalacloud_model_endpoints.md)
- [ACI/1 Gateway: Attested Gateway, Unattested Inference Host](aci_gateway.md)
- [NanoGPT Chutes Evidence: No Nonce Binding, No Serving Instance](nanogpt_chutes_evidence.md)

NearCloud sends an authenticated model-key routing hint, but gateway behavior
can ignore it and non-chat backend affinity is not established. Generic image
errors do not identify key retirement, so automatic image recovery is unsupported.
See [NEAR routing limitations](../providers/near/near_attestation.md#nearcloud-model-routing).
