package attestation

import "slices"

// DefaultAllowFail lists the factor names that are allowed to fail without
// blocking the proxy. Every factor in KnownFactors that is NOT in this list
// is enforced by default, so a new factor added to KnownFactors is enforced
// until it is listed here.
var DefaultAllowFail = []string{
	FactorTEEQuotePresent,
	FactorTEEQuoteStructure,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorIntelPCSCollateral,
	FactorTEETCBCurrent,
	FactorNvidiaPayloadPresent,
	FactorNvidiaClaims,
	FactorNvidiaNRAS,
	FactorE2EECapable,
	FactorE2EEUsable,
	FactorResponseSchema,
	FactorTLSKeyBinding,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorComponentRecognition,
	FactorCPUIDRegistry,
	// Gateway factors.
	FactorGWQuotePresent,
	FactorGWQuoteStructure,
	FactorGWHardwareConfig,
	FactorGWBootConfig,
	FactorGWReportData,
	FactorGWCPUIDRegistry,
}

// NearcloudDefaultAllowFail is the nearcloud-specific default allow_fail list.
// It enforces more factors than the global DefaultAllowFail, reflecting the
// nearcloud provider's stronger attestation support.
var NearcloudDefaultAllowFail = []string{
	// NEAR does not publish authenticated MRSEAM/MRTD reference values
	// in-band, and teep's allowlist changes only with a binary release.
	// An unlisted measurement is reported and does not block requests
	// until teep verifies allowlist updates out-of-band.
	// SEE: docs/attestation_gaps/dstack_integrity.md
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorComponentRecognition,
	FactorCPUIDRegistry,
	FactorResponseSchema,
	// The newer DeepSeek-V4.1-Flash-1017 and -abliterated composes pin
	// the platform manifest of nearaidev/compose-manager-launcher; the
	// older captured GLM-5.3-Flash composes pin its index. The attestation
	// that its build workflow logs in Rekor names the image index digest.
	// Searching Rekor for this manifest digest finds no entry, so teep
	// looks for the signed index through Docker Hub's tags. This
	// provider-wide exception also permits missing entries for other
	// model and gateway images. Enforcing the factor is a separate change
	// that needs live fleet data.
	// SEE: docs/providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest
	FactorSigstoreVerify,
	// compose_manager_actions fails for 9 of 14 recorded NEAR action logs:
	// they report deployments whose compose file builds an image in the CVM
	// or pins an image by tag. The failure is reported until every instance
	// passes; enforcement is a separate change.
	// SEE: docs/attestation_gaps/near_compose_manager.md
	FactorCMActions,
	// Gateway factors.
	// The gateway measurement allowlist changes only with a teep release, so
	// an unlisted gateway release makes this factor fail for every request.
	// Any unlisted measurement is reported and does not block requests until
	// teep verifies an allowlist update without a release.
	FactorGWMeasurement,
	FactorGWHardwareConfig,
	FactorGWBootConfig,
	FactorGWReportData,
	FactorGWCPUIDRegistry,
}

// VeniceDefaultAllowFail is the venice-specific default allow_fail list for
// the dstack attestation format. It is the global DefaultAllowFail and one
// more factor. The ACI/1 models of Venice use VeniceACIDefaultAllowFail.
var VeniceDefaultAllowFail = append(slices.Clone(DefaultAllowFail),
	// The Venice dstack composes pin the platform manifest of
	// nearaidev/compose-manager-launcher (079a14b4…). The attestation that
	// its build workflow logs in Rekor names the image index digest.
	// Searching Rekor for this manifest digest finds no entry, so teep
	// looks for the signed index through Docker Hub's tags. This
	// provider-wide exception also permits missing entries for other
	// model images. Enforcing the factor is a separate change that needs
	// live fleet data.
	// SEE: docs/providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest
	FactorSigstoreVerify,
)

// NeardirectDefaultAllowFail is the neardirect-specific default allow_fail
// list. It enforces more factors than the global DefaultAllowFail, reflecting
// the neardirect provider's stronger attestation support.
var NeardirectDefaultAllowFail = []string{
	// NEAR does not publish authenticated MRSEAM/MRTD reference values
	// in-band, and teep's allowlist changes only with a binary release.
	// An unlisted measurement is reported and does not block requests
	// until teep verifies allowlist updates out-of-band.
	// SEE: docs/attestation_gaps/dstack_integrity.md
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorComponentRecognition,
	FactorCPUIDRegistry,
	FactorResponseSchema,
	// The newer DeepSeek-V4.1-Flash-1017 and -abliterated composes pin
	// the platform manifest of nearaidev/compose-manager-launcher; the
	// older captured GLM-5.3-Flash composes pin its index. The attestation
	// that its build workflow logs in Rekor names the image index digest.
	// Searching Rekor for this manifest digest finds no entry, so teep
	// looks for the signed index through Docker Hub's tags. This
	// provider-wide exception also permits missing entries for other
	// model images. Enforcing the factor is a separate change that needs
	// live fleet data.
	// SEE: docs/providers/near/near_attestation.md#supply-chain-image-index-and-platform-manifest
	FactorSigstoreVerify,
	// compose_manager_actions fails for 9 of 14 recorded NEAR action logs:
	// they report deployments whose compose file builds an image in the CVM
	// or pins an image by tag. The failure is reported until every instance
	// passes; enforcement is a separate change.
	// SEE: docs/attestation_gaps/near_compose_manager.md
	FactorCMActions,
}

// NanoGPTDefaultAllowFail is the nanogpt-specific default allow_fail list.
// NanoGPT currently exposes dstack-style evidence without consistently
// replayable nonce binding, NVIDIA, compose, supply-chain, or event-log
// integrity evidence, so only these known failing factors are allowed.
var NanoGPTDefaultAllowFail = []string{
	FactorNonceMatch,
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorResponseSchema,
	FactorTEEReportData,
	FactorNvidiaSignature,
	FactorNvidiaClientNonce,
	FactorNvidiaNRAS,
	FactorE2EEUsable,
	FactorTLSKeyBinding,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorComponentRecognition,
	FactorCPUIDRegistry,
	FactorComposeBinding,
	FactorSigstoreVerify,
	FactorEventLogIntegrity,
}

// PhalaCloudDefaultAllowFail is the phalacloud-specific default allow_fail
// list. PhalaCloud currently routes to backends without consistently
// replayable nonce, NVIDIA, compose, supply-chain, or event-log integrity
// evidence, so only these known failing factors are allowed.
var PhalaCloudDefaultAllowFail = []string{
	FactorNonceMatch,
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorResponseSchema,
	FactorNvidiaSignature,
	FactorNvidiaClientNonce,
	FactorNvidiaNRAS,
	FactorE2EEUsable,
	FactorTLSKeyBinding,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorBuildTransparency,
	FactorCPUIDRegistry,
	FactorComposeBinding,
	FactorSigstoreVerify,
	FactorEventLogIntegrity,
}

// ChutesDefaultAllowFail is the chutes-specific default allow_fail list.
// Chutes runs sek8s inside Intel TDX VMs and supports NVIDIA GPU attestation.
// Core TDX quote integrity (structure, cert chain, signature, debug mode,
// MRTD/MRSEAM) and REPORTDATA binding are enforced. TDX hardware/boot config
// and NVIDIA NRAS are allowed to fail because these factors are not yet
// consistent across the Chutes fleet. nvidia_signature is allowed to fail
// until the operator decides to enforce it; the GPU evidence now verifies on
// all direct Chutes captures (requester nonce of chutes.GPURequesterNonce).
// Supply-chain and build provenance
// factors remain allowed-to-fail until the sek8s platform exposes the
// necessary evidence.
var ChutesDefaultAllowFail = []string{
	// The Chutes evidence response echoes no nonce, so nonce_match fails on
	// every instance. The client nonce is checked by tee_reportdata_binding
	// and nvidia_nonce_client_bound, which stay enforced.
	FactorNonceMatch,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorNvidiaSignature,
	FactorNvidiaNRAS,
	FactorTLSKeyBinding,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorComponentRecognition,
	FactorCPUIDRegistry,
	FactorResponseSchema,
}

// TinfoilCloudDefaultAllowFail is the tinfoil_v3_cloud default allow_fail
// list.
//
// DANGER: this list accepts a provider that proves nothing about the endpoint
// that runs the model. Every core TEE factor below fails because Tinfoil's
// router exposes no backend evidence, and each one is listed here so the
// provider stays usable. The router itself is verified, in Tier 4. Removing an
// entry blocks tinfoil_v3_cloud entirely; that is the honest default and it is
// held back only because the alternative is no service.
// SEE: docs/attestation_gaps/tinfoil_cloud_integrity.md
//
// Tinfoil runs its own TEE stack (TDX or SEV-SNP) with Sigstore supply chain
// verification instead of compose-based binding.
//
// The gateway REPORTDATA binding and Sigstore code verification are enforced.
// The core tee_reportdata_binding is allow_fail below, because the router
// carries no backend evidence; gateway_tee_reportdata_binding is what proves
// the HPKE key clients encrypt to, and what authorises E2EE for this provider.
// SEE: ReportInput.E2EEKeyBoundByGateway.
// cpu_id_registry is allowed to fail because Tinfoil does not participate in
// Proof of Cloud. intel_pcs_collateral is allowed because SEV-SNP uses AMD
// KDS instead of Intel PCS. SEV-SNP certificate-chain and quote-signature
// checks require a VCEK request, which Tinfoil's getter sends to
// kds-proxy.tinfoil.sh, not to kdsintf.amd.com. That request is often
// unavailable or returns errors for tinfoil_v3_cloud; the gateway pair carries
// that fetch now that the router reports there, so both pairs are listed.
// allow_fail applies to the factor, not to the cause: it lets both a
// retrieval failure (FetchErr) and a rejection (CertChainErr, SignatureErr,
// including a 4xx for the VCEK URL) through. Both still appear in the report.
// NVIDIA GPU and CPU-GPU/NVSwitch binding factors are
// reported but currently allowed to fail by default, due to the hashing
// issue documented in docs/attestation_gaps/tinfoil_nvidia_json.md
// response_schema is enforced: the parser reads the document Tinfoil serves,
// and a member teep cannot account for is a document it cannot verify.
var TinfoilCloudDefaultAllowFail = []string{
	FactorCPUIDRegistry,
	FactorIntelPCSCollateral,
	FactorNvidiaPayloadPresent,
	FactorNvidiaSignature,
	FactorNvidiaClaims,
	FactorCPUGPUChain,
	FactorNVSwitchBinding,
	FactorComponentRecognition,

	// DANGER: these two run the VCEK fetch through kds-proxy.tinfoil.sh for the
	// router. The core pair below covered it while the router reported in the
	// core tier; moving the router to the gateway tier made the fetch enforced
	// and a KDS outage blocking. Allowing them also lets a rejected certificate
	// or report signature through, not only a retrieval failure.
	// SEE: TestTinfoilCloud_KDSOutageDoesNotBlock.
	FactorGWCertChain,
	FactorGWQuoteSignature,

	// No backend evidence. The router is the only attested principal, so every
	// factor that describes the endpoint running the model fails.
	FactorTEEQuotePresent,
	FactorTEEQuoteStructure,
	FactorTEECertChain,
	FactorTEEQuoteSignature,
	FactorTEEDebugDisabled,
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorTEEReportData,
	FactorTEETCBCurrent,
	FactorTEETCBNotRevoked,
	FactorMeasuredWeights,
}

// TinfoilDirectDefaultAllowFail is the tinfoil_v3_direct default allow_fail
// list. Direct inference attests per-model enclaves; NVSwitch binding is
// reported but currently allowed to fail by default. response_schema is
// enforced, for the reason given on the cloud list. tee_boot_config is
// enforced here and not on the cloud list: a per-model enclave exposes the
// hardware platform measurements (MRTD + RTMR0 for TDX) that must match the
// Sigstore-attested tinfoilsh/hardware-measurements registry, and the cloud
// router exposes none.
var TinfoilDirectDefaultAllowFail = []string{
	FactorCPUIDRegistry,
	FactorIntelPCSCollateral,
	FactorNVSwitchBinding,
	FactorComponentRecognition,
}

func compatibilityAllowFail() []string {
	return append(slices.Clone(ACIDefaultAllowFail), FactorACIKeysetBinding, FactorACISessionVerified,
		FactorACISessionHost, FactorACIReceiptVerified, FactorACIRequestTransformationVerified)
}

// VeniceACIDefaultAllowFail is the default allow_fail list for the ACI/1
// models of Venice. Compatibility quotes omit the full keyset binding.
// Some routes also omit GPU evidence.
var VeniceACIDefaultAllowFail = append(compatibilityAllowFail(),
	// The November Venice sample omitted GPU evidence. The December
	// Qwen sample included it. Check both factors when evidence is
	// available. A passing sample does not change the fleet policy.
	// SEE: docs/attestation_gaps/aci_gateway.md#inference-host-and-upstream-gaps.
	FactorNvidiaSignature,
	FactorNvidiaClientNonce,
)

// ACIDefaultAllowFail is the default allow_fail list for models that return
// the ACI/1 attestation format of the private-ai-gateway. Selected per
// response format, not per provider: Venice's dstack models use
// VeniceDefaultAllowFail.
// SEE: config.MergedAllowFail.
//
// DANGER: this list accepts a provider that proves nothing about the machine
// that runs the model. The ACI/1 quote describes the private-ai-gateway CVM
// (zero GPUs, downstream TLS hop, model-agnostic KMS keys), verified in
// Tier 4; every core factor that describes the inference host fails and is
// listed here so the provider stays usable. Removing an entry blocks every
// ACI/1 model; that is the honest default and it is held back only because
// the alternative is no service.
//
// Enforced and deliberately absent from this list: aci_key_custody
// and gateway_tee_reportdata_binding authenticate the gateway's
// KMS-issued secp256k1 key. They do not prove the derivation of
// Phala Cloud's X25519 key. Authorization checks the gateway binding
// (SEE: provider.GatewayBindsE2EEKey). Also enforced: the gateway quote
// chain (gateway_nonce_match, quote present/structure/cert_chain/signature,
// debug_disabled, event_log_integrity) and the NVIDIA payload
// signature and nonce factors — the relayed GPU evidence is real and
// client-nonce-fresh even though cpu_gpu_chain cannot bind it to the
// attested CPU.
var ACIDefaultAllowFail = []string{
	// No inference-host evidence. The gateway is the only attested
	// principal, so every core factor that describes the machine running
	// the model fails.
	FactorTEEQuotePresent,
	FactorTEEQuoteStructure,
	FactorTEECertChain,
	FactorTEEQuoteSignature,
	FactorTEEDebugDisabled,
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorTEEReportData,
	FactorIntelPCSCollateral,
	FactorTEETCBCurrent,
	FactorTEETCBNotRevoked,
	FactorMeasuredWeights,
	FactorEventLogIntegrity,
	FactorCPUGPUChain,
	FactorCPUIDRegistry,

	// ACI/1 publishes no compose manifest and no image digests, so the
	// compose supply-chain factors fail structurally.
	// SEE: docs/attestation_gaps/aci_gateway.md.
	FactorComposeBinding,
	FactorSigstoreVerify,
	FactorBuildTransparency,
	FactorProviderSigner,
	FactorComponentSignature,
	FactorComponentRecognition,

	// Waivers venice already carries via the global DefaultAllowFail.
	FactorNvidiaPayloadPresent,
	FactorNvidiaClaims,
	FactorNvidiaNRAS,
	FactorE2EECapable,
	FactorE2EEUsable,
	FactorResponseSchema,
	FactorTLSKeyBinding,

	// Gateway waivers. hardware_config and boot_config: RTMR0 depends on
	// the CPU count and memory of the gateway VM and has no list, and the
	// RTMR1 and RTMR2 lists (aci.GatewayMeasurementPolicy) change only with a
	// teep release, while the provider publishes new gateway images more
	// often; cpu_id_registry mirrors nearcloud — a Proof of
	// Cloud outage must not block. gateway_compose_binding is enforced: the
	// gateway publishes its app_compose and the quote's MRConfigID measures
	// it.
	FactorGWHardwareConfig,
	FactorGWBootConfig,
	FactorGWCPUIDRegistry,

	// The gateway measurement allowlist for private-ai-gateway (reached by
	// Venice, Phala Cloud, and NanoGPT) changes only with a teep release, so
	// an unlisted gateway release makes this factor fail for every request.
	// Any unlisted measurement is reported and does not block requests until
	// teep verifies an allowlist update without a release.
	FactorGWMeasurement,

	// The gateway attests itself, not a backend for the requested model.
	// The gateway variant of the response names no model; the Venice
	// variant names one only as the provider's assertion.
	FactorACIBackendNamed,
}

// PhalaCloudACIDefaultAllowFail is the default allow_fail list for the ACI/1
// report of Phala Cloud. Phala Cloud verifies the report of
// /v1/aci/attestation, which describes only the gateway and carries no GPU
// evidence, so the GPU signature and nonce factors that ACIDefaultAllowFail
// enforces fail here and are allowed to fail. The upstream GPU evidence that
// exists is in the attested sessions, a snapshot that the client nonce does
// not reach. The report echoes no nonce, so nonce_match and
// gateway_nonce_match fail and are allowed; freshness rests on the enforced
// gateway_tee_reportdata_binding. The keyset lists the TLS key of the host,
// and the attester pins it, so tls_key_binding is enforced. The pinned
// session of a model can be of a gateway whose evidence does not cover the
// model host (the NEAR AI gateway), so aci_session_host_attested fails for
// that model and is allowed to fail.
var PhalaCloudACIDefaultAllowFail = append(
	slices.DeleteFunc(slices.Clone(ACIDefaultAllowFail), func(f string) bool { return f == FactorTLSKeyBinding }),
	FactorNvidiaSignature,
	FactorNvidiaClientNonce,
	FactorNonceMatch,
	FactorGWNonceMatch,
	FactorACISessionHost,
	FactorACIRequestTransformationVerified,
	FactorACIX25519Derivation,
)

// NanoGPTACIDefaultAllowFail is the default allow_fail list for the gateway
// variant of the ACI/1 response that NanoGPT relays. The variant echoes no
// nonce, so nonce_match and gateway_nonce_match fail and are allowed;
// freshness rests on the enforced gateway_tee_reportdata_binding, and the GPU
// evidence nonce on the enforced nvidia_nonce_client_bound.
var NanoGPTACIDefaultAllowFail = append(compatibilityAllowFail(),
	FactorNonceMatch,
	FactorGWNonceMatch,
)

// KnownFactors is the complete set of factor names produced by BuildReport.
// Used by config validation to reject typos in the allow_fail list.
var KnownFactors = []string{
	FactorNonceMatch, FactorTEEQuotePresent, FactorTEEQuoteStructure, FactorTEECertChain,
	FactorTEEQuoteSignature, FactorTEEDebugDisabled,
	FactorTEEMeasurement, FactorTEEHardwareConfig, FactorTEEBootConfig,
	FactorSigningKeyPresent, FactorResponseSchema,
	FactorTEEReportData, FactorIntelPCSCollateral, FactorTEETCBCurrent,
	FactorTEETCBNotRevoked, FactorNvidiaPayloadPresent, FactorNvidiaSignature, FactorNvidiaClaims,
	FactorNvidiaClientNonce, FactorNvidiaNRAS, FactorE2EECapable, FactorE2EEUsable,
	FactorACIKeyCustody, FactorACIBackendNamed, FactorACISessionVerified, FactorACISessionHost,
	FactorACIReceiptVerified, FactorACIRequestTransformationVerified, FactorACIX25519Derivation, FactorACIKeysetBinding, FactorTLSKeyBinding, FactorCPUGPUChain, FactorNVSwitchBinding,
	FactorMeasuredWeights, FactorBuildTransparency, FactorComponentRecognition,
	FactorProviderSigner, FactorComponentSignature, FactorCPUIDRegistry,
	FactorComposeBinding, FactorSigstoreVerify, FactorSigstoreCode, FactorEventLogIntegrity,
	FactorCMQuote, FactorCMTCB, FactorCMActions,
	// Gateway factors.
	FactorGWNonceMatch, FactorGWQuotePresent, FactorGWQuoteStructure,
	FactorGWCertChain, FactorGWQuoteSignature, FactorGWDebugDisabled,
	FactorGWMeasurement, FactorGWHardwareConfig, FactorGWBootConfig,
	FactorGWReportData, FactorGWComposeBinding, FactorGWCPUIDRegistry,
	FactorGWEventLogIntegrity, FactorGWTCBCurrent, FactorGWTCBNotRevoked,
}

// OnlineFactors lists factors whose evaluation requires network access to
// external services (Intel PCS, NVIDIA NRAS, Proof of Cloud, Sigstore/Rekor,
// live E2EE inference test).
//
// e2ee_usable is included because it is evaluated via a live encrypted
// inference against the provider (see testE2EE in cmd/teep/main.go). The
// local crypto self-test (TestE2EESetup) validates key exchange and encryption
// without network access, but does not exercise the full E2EE round-trip and
// is therefore not sufficient to satisfy e2ee_usable in online mode.
//
// In --offline mode every factor in this list is automatically added to
// allow_fail so that the absence of network connectivity cannot block
// requests.
var OnlineFactors = []string{
	FactorIntelPCSCollateral,
	FactorTEETCBCurrent,
	FactorTEETCBNotRevoked,
	FactorNvidiaNRAS,
	FactorE2EEUsable,
	FactorBuildTransparency,
	FactorProviderSigner,
	FactorComponentSignature,
	FactorCPUIDRegistry,
	FactorSigstoreVerify,
	FactorSigstoreCode,
	FactorGWCPUIDRegistry,
	FactorCMTCB,
	FactorCMActions,

	// Gateway certificate chain, quote signature, and measurement stay out of
	// OnlineFactors: Intel TDX verifies all three locally, and operator
	// gateway_mrtd_allow/gateway_mrseam_allow pins verify locally on both TDX
	// and SEV-SNP gateways. BuildReport allows gateway_tee_measurement offline
	// only for a parseable SEV-SNP gateway with no local pin when --offline
	// skipped Tinfoil Sigstore reference retrieval.
	FactorGWTCBCurrent,
	FactorGWTCBNotRevoked,
}

// WithOfflineAllowFail returns a new allow_fail list that unions the given
// list with OnlineFactors. Used when --offline mode is active to prevent
// online-dependent factors from blocking requests.
func WithOfflineAllowFail(allowFail []string) []string {
	have := make(map[string]bool, len(allowFail))
	for _, f := range allowFail {
		have[f] = true
	}
	merged := append([]string(nil), allowFail...)
	for _, f := range OnlineFactors {
		if !have[f] {
			merged = append(merged, f)
		}
	}
	return merged
}

// WithAllowFail returns a new allow_fail list with the given factor added
// if not already present. Returns a copy; does not modify the input slice.
func WithAllowFail(allowFail []string, factor string) []string {
	if slices.Contains(allowFail, factor) {
		return append([]string(nil), allowFail...)
	}
	merged := append([]string(nil), allowFail...)
	return append(merged, factor)
}
