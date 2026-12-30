package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
)

// factorInfo describes a single verification factor for the help system.
type factorInfo struct {
	Name        string
	Tier        int
	Summary     string // one-line for help listing
	Description string // full explanation for 'teep help <factor>'
}

// tierInfo describes one verification tier.
type tierInfo struct {
	Number      int
	Name        string // e.g. "Core Attestation"
	Label       string // e.g. "Tier 1: Core Attestation"
	Description string
}

const (
	helpQuotePresent = "Checks for a TDX quote or SEV-SNP report. Separate factors check its " +
		"structure, certificate chain and signature."
	helpQuoteStructure = "Checks that teep can parse an Intel TDX quote (QuoteV4 or QuoteV5) or an AMD " +
		"SEV-SNP report."
	helpCertChain = "Checks the certificate chain against the Intel or AMD root. Offline mode " +
		"skips AMD verification that requires the AMD Key Distribution Service."
	helpQuoteSignature = "Checks the signature on the TDX quote or SEV-SNP report. Offline mode skips " +
		"the SEV-SNP signature check."
	helpDebugDisabled = "Checks that the TDX attributes or SEV-SNP guest policy disable debugging. " +
		"Debug mode can expose guest memory to the host."
	helpHardwareConfig = "Checks TDX RTMR0 against the configured hardware allowlist. Without that list " +
		"teep skips the TDX check. For SEV-SNP, guest policy must allow SMT and " +
		"disable debug, the migration agent and single-socket mode. Firmware build and " +
		"version must meet the minimums."
)

const managerScope = "Teep requires compose-manager checks for NEAR and Venice dstack. It also " +
	"checks supplied manager evidence or a verified model compose manifest that " +
	"lists nearaidev/compose-manager-launcher. "

const nonceScope = "An echo alone cannot prove freshness. ACI compatibility routes use the same " +
	"echo for both nonce checks. A missing or mismatched ACI echo fails even if " +
	"gateway_tee_reportdata_binding passes. Venice ACI enforces both echoes by " +
	"default. NanoGPT ACI and Phala Cloud allow both to fail."

// factorRegistry contains all verification factors in report order.
var factorRegistry = []factorInfo{
	// Tier 1: Core Attestation
	{
		Name:    attestation.FactorNonceMatch,
		Tier:    1,
		Summary: "Response nonce matches the client challenge",
		Description: "Compares the response nonce with the client nonce. Chutes fails this check for " +
			"an absent echo or a nonce supplied only by an unverified body. Check " +
			"tee_reportdata_binding for Chutes freshness. " + nonceScope,
	},
	{
		Name:        attestation.FactorTEEQuotePresent,
		Tier:        1,
		Summary:     "Quote or report present",
		Description: helpQuotePresent,
	},
	{
		Name:        attestation.FactorTEEQuoteStructure,
		Tier:        1,
		Summary:     "Quote or report parses",
		Description: helpQuoteStructure,
	},
	{
		Name:        attestation.FactorTEECertChain,
		Tier:        1,
		Summary:     "Certificate chain verifies",
		Description: helpCertChain,
	},
	{
		Name:        attestation.FactorTEEQuoteSignature,
		Tier:        1,
		Summary:     "Quote or report signature verifies",
		Description: helpQuoteSignature,
	},
	{
		Name:        attestation.FactorTEEDebugDisabled,
		Tier:        1,
		Summary:     "Debug mode disabled",
		Description: helpDebugDisabled,
	},
	{
		Name:    attestation.FactorTEEMeasurement,
		Tier:    1,
		Summary: "TEE measurement matches policy",
		Description: "Checks configured TDX MRSEAM and MRTD allowlists or the SEV-SNP launch " +
			"measurement. Without measurement policy teep skips the allowlist check. For " +
			"Tinfoil Direct, teep checks the launch measurement against the Sigstore " +
			"predicate.",
	},
	{
		Name:        attestation.FactorTEEHardwareConfig,
		Tier:        1,
		Summary:     "Hardware configuration meets policy",
		Description: helpHardwareConfig,
	},
	{
		Name:    attestation.FactorTEEBootConfig,
		Tier:    1,
		Summary: "RTMR1/RTMR2 match measurement policy",
		Description: "Checks that RTMR1 and RTMR2 from the TDX quote match the " +
			"configured measurement policy allowlists. RTMR1 reflects the " +
			"kernel and initrd boot chain; RTMR2 reflects the rootfs and " +
			"application layer. Together they prove the boot sequence loaded " +
			"the expected software stack. Skipped when no RTMR1/RTMR2 " +
			"policy is configured. Not applicable to SEV-SNP, which has no " +
			"separate boot measurement; tee_measurement covers it.",
	},
	{
		Name:    attestation.FactorSigningKeyPresent,
		Tier:    1,
		Summary: "Enclave encryption public key present in response",
		Description: "Checks that the attestation response includes the enclave " +
			"encryption public key for the provider's protocol (secp256k1 ECDH, " +
			"Ed25519/X25519, ML-KEM-768, or HPKE X25519). Without it, E2EE " +
			"communication with the enclave is not possible.",
	},
	{
		Name:    attestation.FactorResponseSchema,
		Tier:    1,
		Summary: "Attestation response matches expected schema",
		Description: "Checks that the attestation response JSON contains only " +
			"expected fields and no expected fields are missing. Unknown fields " +
			"may indicate a changed or untested API version; missing fields may " +
			"indicate an incomplete attestation. Tinfoil enforces this factor " +
			"(unknown fields block verification); other providers allow failure.",
	},
	// Tier 2: Binding & Crypto
	{
		Name:    attestation.FactorTEEReportData,
		Tier:    2,
		Summary: "REPORTDATA binds enclave key to quote",
		Description: "Verifies that the hardware REPORTDATA field cryptographically " +
			"binds the attested public key and client nonce (and TLS fingerprint " +
			"where supported) to the quote. The layout depends on the provider: " +
			"Keccak-256 of the secp256k1 key and nonce on dstack and Venice v1, " +
			"SHA-256 of the Ed25519 address and TLS fingerprint plus nonce on NEAR, " +
			"SHA-256 of the nonce and ML-KEM-768 key on Chutes, and the endorsed " +
			"crypto_material and device_evidence hashes on Tinfoil. Without this " +
			"binding, an attacker can substitute the key while leaving the quote intact.",
	},
	{
		Name:    attestation.FactorIntelPCSCollateral,
		Tier:    2,
		Summary: "Intel PCS collateral fetched",
		Description: "Verifies that collateral (TCB info, CRLs) was successfully " +
			"fetched from the Intel Provisioning Certification Service (PCS). " +
			"Collateral is required for TCB currency and revocation checks. " +
			"Skipped in --offline mode or when the Intel PCS is unreachable.",
	},
	{
		Name:    attestation.FactorTEETCBCurrent,
		Tier:    2,
		Summary: "TEE meets the platform currency policy",
		Description: "For TDX, teep checks Intel PCS collateral and only UpToDate passes. SWHardeningNeeded fails because the quote does not prove software mitigations. " +
			"Online collateral errors and missing or unrecognized TCB statuses fail closed, while --offline mode skips this TDX check and reports the raw TCB version. " +
			"Teep reports advisory IDs when available. For SEV-SNP, teep checks minimum firmware and microcode levels.",
	},
	{
		Name:    attestation.FactorTEETCBNotRevoked,
		Tier:    2,
		Summary: "TEE passes the platform revocation or version check",
		Description: "For TDX, teep requires verified Intel PCS collateral including the PCK revocation list and a recognized TCB status other than Revoked. " +
			"Online collateral errors and missing or unrecognized statuses fail closed, while --offline mode skips this TDX check. " +
			"For SEV-SNP, teep checks minimum versions without consulting the AMD revocation list.",
	},
	{
		Name:    attestation.FactorNvidiaPayloadPresent,
		Tier:    2,
		Summary: "NVIDIA attestation payload present",
		Description: "Checks that the attestation response has an NVIDIA " +
			"payload or GPU evidence. Nothing is verified here: " +
			"nvidia_signature verifies the evidence.",
	},
	{
		Name:    attestation.FactorNvidiaSignature,
		Tier:    2,
		Summary: "NVIDIA payload signature verified",
		Description: "Verifies each GPU's certificate chain to the pinned " +
			"NVIDIA root and its SPDM ECDSA P-384 signature over the expected " +
			"requester nonce, for an EAT payload or direct SPDM evidence. It " +
			"fails when any GPU did not verify or no signature was checked.",
	},
	{
		Name:    attestation.FactorNvidiaClaims,
		Tier:    2,
		Summary: "NVIDIA EAT nonce matches and evidence verified",
		Description: "For an EAT payload, checks that its top-level nonce " +
			"matches the client nonce and that the evidence verified. It " +
			"fails when the evidence did not verify, and is not applicable " +
			"to direct SPDM evidence, which carries no claims. The GPU " +
			"architecture, GPU count, driver version and confidential " +
			"computing mode that a payload reports are not checked.",
	},
	{
		Name:    attestation.FactorNvidiaClientNonce,
		Tier:    2,
		Summary: "NVIDIA nonce bound directly to client",
		Description: "Verifies that the nonce embedded in the NVIDIA GPU attestation " +
			"payload matches the client-supplied nonce directly. This proves " +
			"the GPU attestation is fresh and was generated for this specific " +
			"verification session without depending on the provider to relay " +
			"the nonce.",
	},
	{
		Name:    attestation.FactorNvidiaNRAS,
		Tier:    2,
		Summary: "NVIDIA NRAS RIM measurement verification",
		Description: "Posts the GPU attestation evidence (EAT) to NVIDIA's Remote " +
			"Attestation Service (NRAS) for server-side measurement comparison " +
			"against NVIDIA's Reference Integrity Manifest (RIM). The RIM " +
			"contains known-good firmware hashes for each GPU model. NRAS " +
			"returns a signed JWT with the overall attestation result, which " +
			"is verified using NVIDIA's JWKS. This complements local SPDM " +
			"verification: local catches compromised evidence without trusting " +
			"NVIDIA's cloud; NRAS catches firmware measurement mismatches " +
			"that local verification cannot detect without the RIM. Skipped " +
			"in --offline mode or when the payload is JWT (already NRAS-verified).",
	},
	{
		Name:    attestation.FactorE2EECapable,
		Tier:    2,
		Summary: "Enclave key supports E2EE key exchange",
		Description: "Checks the public key for the selected encryption protocol. " +
			"Canonical ACI v2.1 requires a valid X25519 key in the verified keyset.",
	},
	{
		Name:    attestation.FactorE2EEUsable,
		Tier:    2,
		Summary: "E2EE test inference succeeded",
		Description: "Checks encrypted inference with the key for the selected protocol. " +
			"Standalone verification can send a live probe. The proxy checks " +
			"the response to user traffic. Clear content or a decryption error fails the check.",
	},
	{
		Name:    attestation.FactorACIKeyCustody,
		Tier:    2,
		Summary: "ACI/1 key custody chain verified to an accepted KMS root",
		Description: "Checks the workload keyset digest, signing key membership, " +
			"and expiry within 365 days. Verifies the KMS signature chains " +
			"against accepted roots and the measured application ID. On " +
			"authenticated compatibility, canonical v2, and canonical v2.1 " +
			"routes, allow_fail permits only an unlisted root and measured " +
			"application ID pair; canonical v2.1 also requires both chains " +
			"to match that pair and aci_keyset_binding to pass. Never waives " +
			"expired, over-365-day, malformed, or invalid-signature keysets. " +
			"For v2.1 the second chain covers a secp256k1 counterpart. See " +
			"aci_x25519_derivation for the missing link to the X25519 key.",
	},
	{
		Name:    attestation.FactorACIBackendNamed,
		Tier:    2,
		Summary: "ACI/1 evidence binds a backend for the requested model",
		Description: "ACI/1 specific: passes only when attested evidence binds " +
			"the backend that serves the requested model. The quote attests " +
			"the gateway, not a backend, and its REPORTDATA binds no model, so " +
			"the factor fails today. The detail names the model and " +
			"upstream_model fields of the Venice variant as the provider's " +
			"assertion when the response has them. Allowed to fail by default " +
			"for ACI/1, so every ACI/1 report states the gap. Not applicable " +
			"for other formats.",
	},
	{
		Name:    attestation.FactorACISessionVerified,
		Tier:    2,
		Summary: "At least one attested model session passed the audit",
		Description: "For Phala Cloud, teep lists the attested " +
			"sessions behind the requested model, fetches a bounded set of " +
			"them, and audits the evidence of each: the TDX quote and its " +
			"TCB, MRTD and MRSEAM, the REPORTDATA binding to the session's " +
			"nonce, the channel binding, the GPU evidence (none for a NEAR AI " +
			"gateway session; see aci_session_host_attested), and for the " +
			"Phala model CVM and the NEAR AI gateway the compose binding and " +
			"the event-log replay. Each " +
			"request pins the sessions that pass (aci_session_ids), and the " +
			"gateway forwards it only through one of them. Fails when no " +
			"session passes. Venice and NanoGPT allow missing sessions on ACI compatibility routes.",
	},
	{
		Name:    attestation.FactorACISessionHost,
		Tier:    2,
		Summary: "Pinned session evidence covers the model host",
		Description: "For Phala Cloud, this passes when the evidence of " +
			"every pinned session covers the model host that serves the " +
			"request. The evidence of a NEAR AI gateway session " +
			"(private-ai-verifier/near-ai-gateway/v1) covers that gateway, " +
			"which forwards the request to a model host that no evidence " +
			"covers, and has no GPU evidence. teep pins such a session only " +
			"when the session list holds no session of a model host. Allowed to " +
			"fail by default for Phala Cloud, so the report states the gap. " +
			"Skipped on Phala Cloud when no session is pinned. Venice and NanoGPT allow this failure on ACI compatibility routes.",
	},
	{
		Name:    attestation.FactorACIReceiptVerified,
		Tier:    2,
		Summary: "Signed ACI receipt verified for the response",
		Description: "For Phala Cloud, teep verify requires a signed receipt once it accepts the probe response headers, " +
			"even if the stream later fails. It checks the keyset, route, serving time, pinned session, forwarding evidence, " +
			"response hash and reproducible request hash. A missing or invalid receipt fails this enforced check. " +
			"Without accepted headers the check stays deferred. Replay keeps failures and defers recorded passes. " +
			"Teep serve checks each successful response separately. Venice and NanoGPT allow missing receipts on ACI compatibility routes.",
	},
	{
		Name:    attestation.FactorACIRequestTransformationVerified,
		Tier:    2,
		Summary: "Signed receipt confirms the forwarded request body",
		Description: "For a signed ACI receipt, teep compares the final request hash with the body after removing session constraints. " +
			"Other rewrites and unknown serialization fail this check. Phala Cloud allows this failure by default. " +
			"Phala Cloud still requires forwarding evidence and a pinned session. Venice and NanoGPT allow this failure on ACI compatibility routes.",
	},
	{
		Name:    attestation.FactorACIX25519Derivation,
		Tier:    2,
		Summary: "KMS proves derivation of the ACI X25519 key",
		Description: "The canonical ACI quote binds the X25519 key. The KMS signs a secp256k1 counterpart. " +
			"The signatures do not prove that both keys derive from the same secret. Phala Cloud allows this finding by default.",
	},
	{
		Name:    attestation.FactorACIKeysetBinding,
		Tier:    2,
		Summary: "Gateway quote binds the complete ACI keyset",
		Description: "The canonical ACI/1 gateway quote must bind the digest of the complete workload keyset and the client nonce. " +
			"Venice and NanoGPT compatibility quotes cover the secp256k1 address and nonce only. Both providers allow this failure by default on ACI routes. " +
			"Allowing it cannot authorize an X25519 key.",
	},
	// Tier 3: Supply Chain & Channel Integrity
	{
		Name:    attestation.FactorTLSKeyBinding,
		Tier:    3,
		Summary: "TLS certificate key matches attestation",
		Description: "Checks that the server TLS certificate public key matches " +
			"the attested TLS fingerprint or keyset TLS key. Without this " +
			"binding, a man-in-the-middle at a load balancer outside the " +
			"attested boundary can intercept traffic even when a genuine TEE " +
			"is running.",
	},
	{
		Name:    attestation.FactorCPUGPUChain,
		Tier:    3,
		Summary: "Binding between CPU and GPU evidence",
		Description: "This factor passes only if the Tinfoil verifier confirms that " +
			"CPU REPORTDATA binds the GPU evidence hash. " +
			"The verifier rejects all device evidence items, so no supported route passes. " +
			"Even when tee_reportdata_binding and nvidia_nonce_client_bound authenticate " +
			"the same client nonce, that nonce proves neither a joint request nor that " +
			"the CPU and GPU are on the same machine.",
	},
	{
		Name:    attestation.FactorNVSwitchBinding,
		Tier:    3,
		Summary: "NVSwitch fabric verification",
		Description: "Tinfoil-specific check for NVSwitch inter-GPU fabric evidence. " +
			"Passes when GPU evidence is bound in REPORTDATA and either the " +
			"NVSwitch evidence hash matches REPORTDATA or the GPU topology " +
			"does not require NVSwitch. Fails when NVSwitch is expected and " +
			"its hash does not match. Skips when Tinfoil supply chain or GPU " +
			"evidence is absent; currently skips on Tinfoil routes because " +
			"the verifier rejects all device evidence items. Not applicable " +
			"for other providers.",
	},
	{
		Name:    attestation.FactorMeasuredWeights,
		Tier:    3,
		Summary: "Model weight hashes verified in attestation",
		Description: "Checks whether the attestation includes hashes of the model " +
			"weight files loaded at runtime. The TDX MRTD proves the VM image " +
			"(OS, firmware, inference server), not runtime weights. Without " +
			"weight measurement into an RTMR register, a compromised provider " +
			"could load a backdoored model while presenting valid hardware " +
			"attestation. No supported provider currently publishes runtime " +
			"weight hashes, so this factor fails.",
	},
	{
		Name:    attestation.FactorBuildTransparency,
		Tier:    3,
		Summary: "Build transparency evidence meets provider policy",
		Description: "Checks component evidence under the configured supply chain policy. " +
			"For compose images, a Rekor entry can satisfy policy without proof of a publisher signature. " +
			"Teep does not validate the Fulcio chain or independently bind the signed subject to the image digest on this path. " +
			"A pass does not establish that audited source produced the running image.",
	},
	{
		Name:    attestation.FactorComponentRecognition,
		Tier:    3,
		Summary: "Component recognized for provider",
		Description: "Checks whether attested supply-chain components are known " +
			"for this provider and role. For compose-based providers, " +
			"components are container image repositories and model/gateway " +
			"tier membership. For Tinfoil, components are Sigstore-backed " +
			"deployment repositories such as the router, per-model repo, " +
			"or hardware-measurements repo. This factor is allowed to fail " +
			"by default so repo renames and inventory drift are visible " +
			"without weakening signature enforcement.",
	},
	{
		Name:    attestation.FactorProviderSigner,
		Tier:    3,
		Summary: "Provider-wide signer recognized",
		Description: "Checks signer identity against provider policy. For compose images, " +
			"the Rekor certificate identity can be a claim without a verified chain. Provider-wide signers " +
			"may include first-party provider builders and explicitly " +
			"approved third-party signers. Unconstrained Sigstore presence " +
			"does not satisfy this factor.",
	},
	{
		Name:    attestation.FactorComponentSignature,
		Tier:    3,
		Summary: "Component signature policy matched",
		Description: "Checks whether each signed supply-chain component matches " +
			"its component-specific signature policy, such as a Fulcio OIDC " +
			"issuer, workflow identity, source repository, key fingerprint, " +
			"or Tinfoil Sigstore DSSE repository policy.",
	},
	{
		Name:    attestation.FactorCPUIDRegistry,
		Tier:    3,
		Summary: "CPU ID verified against Proof of Cloud",
		Description: "The CPU PPID is extracted from the PCK certificate embedded in " +
			"the TDX quote and verified against the Proof of Cloud registry " +
			"— a vendor-neutral, append-only log of hardware identities " +
			"independently verified by alliance members. When online " +
			"(default), the quote is submitted to trust-servers operated by " +
			"Secret Labs, Nillion, and iEx.ec using threshold multisig. " +
			"Use --offline to skip the registry check and show only the " +
			"extracted PPID.",
	},
	{
		Name:    attestation.FactorComposeBinding,
		Tier:    3,
		Summary: "app_compose hash matches MRConfigID",
		Description: "Verifies that the SHA-256 hash of the app_compose manifest " +
			"(from info.tcb_info in the attestation response) matches the " +
			"MR_CONFIG_ID field in the TDX quote. The MRConfigID encodes " +
			"0x01 + sha256(app_compose), cryptographically binding the " +
			"docker-compose deployment manifest to the hardware attestation. " +
			"This proves the TEE is running the declared container images.",
	},
	{
		Name:    attestation.FactorSigstoreVerify,
		Tier:    3,
		Summary: "Rekor coverage of compose images",
		Description: "Checks Rekor coverage of compose image digests under the image policy. " +
			"When the policy names a signer, teep can use a matching index entry when the platform digest has no direct entry. " +
			"Log presence alone does not verify a publisher signature or prove how the image was built.",
	},
	{
		Name:    attestation.FactorSigstoreCode,
		Tier:    3,
		Summary: "Sigstore code measurements verified",
		Description: "Tinfoil-specific: fetches the Sigstore DSSE bundle from the " +
			"provider's GitHub repo, cryptographically verifies it against the " +
			"Sigstore trusted root, then compares the code measurements in the " +
			"predicate against the live enclave's TDX RTMRs or SEV-SNP launch " +
			"measurement. Passes when both the Sigstore bundle is valid and " +
			"code measurements match. Skipped for non-Tinfoil providers.",
	},
	{
		Name:    attestation.FactorEventLogIntegrity,
		Tier:    3,
		Summary: "Event log replays to match quote RTMRs",
		Description: "Replays the TDX event log by extending each entry's SHA-384 " +
			"digest into the corresponding RTMR (Runtime Measurement Register) " +
			"starting from 48 zero bytes: RTMR_new = SHA384(RTMR_old || digest). " +
			"The four replayed RTMR values are compared against the RTMR values " +
			"in the TDX quote. A match proves the event log is authentic and " +
			"complete — no entries were added, removed, or modified. Skipped " +
			"when no event log entries are present in the attestation response.",
	},
	{
		Name:    attestation.FactorCMQuote,
		Tier:    3,
		Summary: "Compose-manager quote binds its action log",
		Description: managerScope +
			"The manager can start services after boot, outside the initial compose " +
			"measurements. Teep checks both TDX quotes for valid Intel chains, signatures " +
			"and disabled debug mode. MRTD, MRSEAM, MRSIGNERSEAM, MRCONFIGID, MROWNER, " +
			"MROWNERCONFIG, RTMR0-3, TD_ATTRIBUTES, XFAM and TEE_TCB_SVN must match. " +
			"Manager REPORTDATA must contain the SHA-256 digest of the canonical action log " +
			"followed by the client nonce. Equal measurements cannot prove a single TD " +
			"because the host supplies the seed for the dstack instance ID.",
	},
	{
		Name:    attestation.FactorCMTCB,
		Tier:    3,
		Summary: "Compose-manager quote TCB is UpToDate",
		Description: managerScope +
			"Teep requires UpToDate status from Intel PCS for the manager quote. Offline " +
			"mode skips this check.",
	},
	{
		Name:    attestation.FactorCMActions,
		Tier:    3,
		Summary: "Compose-manager deployments follow the rule",
		Description: managerScope +
			"Teep checks each compose_stage and compose_up file against its logged digest " +
			"at the specified commit in nearai/cvm-compose-files. Each service must pin its " +
			"image by digest. Builds, extends, include, interpolated images and unknown " +
			"actions fail. Each compose_manager_started image must pin " +
			"nearaidev/compose-manager by digest. A file that teep cannot verify fails the " +
			"check, including offline. Venice v1 dstack enforces this factor by default. " +
			"NearDirect, NearCloud and Venice sealed chat allow it to fail by default. " +
			"GitHub can serve a fork commit, so " +
			"a match cannot prove publication by NEAR. The check omits service commands, " +
			"entrypoints, mounts, privileges and image repositories. Other callers of " +
			"dstack GetQuote in the TD can also bind an action log.",
	},
	// Tier 4: Gateway Attestation
	{
		Name:    attestation.FactorGWNonceMatch,
		Tier:    4,
		Summary: "Gateway nonce matches the client challenge",
		Description: "Compares the gateway echo with the client nonce. NEAR Cloud and Venice sealed " +
			"chat check separate model and gateway echoes of one client nonce. " + nonceScope,
	},
	{
		Name:        attestation.FactorGWQuotePresent,
		Tier:        4,
		Summary:     "Gateway quote or report present",
		Description: helpQuotePresent,
	},
	{
		Name:        attestation.FactorGWQuoteStructure,
		Tier:        4,
		Summary:     "Gateway quote or report parses",
		Description: helpQuoteStructure,
	},
	{
		Name:        attestation.FactorGWCertChain,
		Tier:        4,
		Summary:     "Gateway certificate chain verifies",
		Description: helpCertChain,
	},
	{
		Name:        attestation.FactorGWQuoteSignature,
		Tier:        4,
		Summary:     "Gateway quote or report signature verifies",
		Description: helpQuoteSignature,
	},
	{
		Name:        attestation.FactorGWDebugDisabled,
		Tier:        4,
		Summary:     "Gateway debug mode disabled",
		Description: helpDebugDisabled,
	},
	{
		Name:    attestation.FactorGWMeasurement,
		Tier:    4,
		Summary: "Gateway measurements match policy",
		Description: "Checks configured TDX MRSEAM and MRTD allowlists. Without either list teep " +
			"skips this TDX check. For Tinfoil Cloud, teep compares the SEV-SNP launch " +
			"measurement with the router reference and applies any configured measurement " +
			"pin.",
	},
	{
		Name:        attestation.FactorGWHardwareConfig,
		Tier:        4,
		Summary:     "Gateway hardware configuration meets policy",
		Description: helpHardwareConfig,
	},
	{
		Name:    attestation.FactorGWBootConfig,
		Tier:    4,
		Summary: "Gateway RTMR1/RTMR2 match policy",
		Description: "Checks that the gateway RTMR1 and RTMR2 from the TDX quote " +
			"match the configured gateway measurement policy allowlists. Verifies " +
			"the gateway booted the expected kernel, initrd, and rootfs. Skipped " +
			"when no gateway RTMR1/RTMR2 policy is configured. Not applicable " +
			"to an SEV-SNP gateway, which has no separate boot measurement; " +
			"gateway_tee_measurement covers it.",
	},
	{
		Name:    attestation.FactorGWReportData,
		Tier:    4,
		Summary: "Gateway REPORTDATA binds the client nonce and route evidence",
		Description: "NEAR Cloud binds the SHA-256 digest of the signing address and TLS fingerprint " +
			"followed by the client nonce. Venice sealed chat binds the gateway Ed25519 " +
			"address followed by the client nonce. Venice and NanoGPT ACI compatibility routes bind " +
			"the secp256k1 address and nonce. They do not bind the relay TLS key. Phala " +
			"Cloud binds the SHA-256 digest of the canonical ACI statement over the keyset " +
			"digest and nonce. Tinfoil Cloud binds the algorithm, nonce and hashes of the " +
			"endorsed crypto_material and device_evidence sections, including the HPKE key.",
	},
	{
		Name:    attestation.FactorGWComposeBinding,
		Tier:    4,
		Summary: "Gateway MRConfigID binds the compose hash",
		Description: "Verifies that the MR_CONFIG_ID field in the gateway's TDX quote " +
			"binds the SHA-256 hash of the gateway's app_compose manifest: version 1 " +
			"holds the hash, and version 3 holds the hash of the dstack launch document " +
			"that contains it. When gateway_compose_hash_allow is configured, the hash " +
			"must appear in that list. When gateway_compose_template_allow, " +
			"gateway_launcher_digest_allow, and gateway_min_commit are configured, the " +
			"compose must also pass the template rule. An SEV-SNP gateway skips " +
			"this check unless a gateway compose policy is set, in which case it fails.",
	},
	{
		Name:    attestation.FactorGWCPUIDRegistry,
		Tier:    4,
		Summary: "Gateway CPU registered in Proof of Cloud",
		Description: "Checks whether the gateway host machine is registered in the " +
			"Proof of Cloud registry using the gateway's TDX quote. Validates " +
			"hardware provenance for the gateway CVM when online checks are enabled.",
	},
	{
		Name:    attestation.FactorGWEventLogIntegrity,
		Tier:    4,
		Summary: "Gateway event log replayed, RTMRs match quote",
		Description: "Replays the gateway's TDX event log entries to recompute " +
			"the four RTMR values, then compares them against the RTMRs in the " +
			"gateway's TDX quote. Ensures the gateway's runtime measurement " +
			"history has not been tampered with.",
	},
	{
		Name:    attestation.FactorGWTCBCurrent,
		Tier:    4,
		Summary: "Gateway TCB meets the platform currency policy",
		Description: "For TDX, teep checks Intel PCS collateral and requires UpToDate. " +
			"The offline mode skips that check. For SEV-SNP, teep compares bootloader, TEE, SNP firmware and microcode versions with minimum levels.",
	},
	{
		Name:    attestation.FactorGWTCBNotRevoked,
		Tier:    4,
		Summary: "Gateway TCB passes the platform revocation or version check",
		Description: "For TDX, teep requires verified Intel PCS collateral including the PCK revocation list and a recognized TCB status other than Revoked. " +
			"The offline mode skips that check. For SEV-SNP, teep checks minimum versions without consulting the AMD revocation list.",
	},
	{
		Name:    attestation.FactorEvidenceVerified,
		Tier:    4,
		Summary: "All required evidence has a verifier",
		Description: "Fails when attestation evidence was fetched but no verifier " +
			"produced a result for it, which would otherwise drop the factors that " +
			"assess that evidence and leave a shorter, all-passing report. Also fails " +
			"when a canonical ACI keyset requires an unsupported encryption suite. Kept out " +
			"of KnownFactors on purpose: no allow_fail list can reach it.",
	},
}

// tierRegistry describes the verification tiers.
var tierRegistry = []tierInfo{
	{
		Number: 1,
		Name:   "Core Attestation",
		Label:  "Tier 1: Core Attestation",
		Description: "Checks the response, client nonce and evidence for the inference host, " +
			"including TDX quotes and SEV-SNP reports. See Tier 4 for gateway evidence.",
	},
	{
		Number: 2,
		Name:   "Binding & Crypto",
		Label:  "Tier 2: Binding & Crypto",
		Description: "Checks bindings between attested components, encryption keys and requests. " +
			"This tier also covers GPU evidence, ACI sessions and receipts. Which checks run " +
			"depends on the provider protocol.",
	},
	{
		Number: 3,
		Name:   "Supply Chain & Channel Integrity",
		Label:  "Tier 3: Supply Chain & Channel Integrity",
		Description: "Checks supply chain and channel integrity, including TLS binding, CPU and GPU " +
			"association, model weights, image provenance, compose manifests, manager " +
			"actions and event logs.",
	},
	{
		Number: 4,
		Name:   "Gateway Attestation",
		Label:  "Tier 4: Gateway Attestation",
		Description: "NEAR Cloud and the ACI gateways of Venice, NanoGPT and Phala Cloud use Intel " +
			"TDX. Tinfoil Cloud uses AMD SEV-SNP. Gateway evidence covers the gateway. It " +
			"cannot by itself authenticate the inference host. Phala Cloud also checks " +
			"upstream sessions separately.",
	},
}

// findFactorByName returns the factorInfo for the given name.
func findFactorByName(name string) (factorInfo, bool) {
	for _, f := range factorRegistry {
		if f.Name == name {
			return f, true
		}
	}
	return factorInfo{}, false
}

// runHelp dispatches to the appropriate help printer.
func runHelp(args []string) {
	if len(args) == 0 {
		printOverview()
		return
	}
	switch args[0] {
	case "serve":
		printServeHelp()
	case "verify":
		printVerifyHelp()
	case "tiers":
		printTiersHelp()
	case "factors":
		printFactorsHelp()
	case "measurements":
		printMeasurementsHelp()
	case "self-check":
		printSelfCheckHelp()
	default:
		if f, ok := findFactorByName(args[0]); ok {
			printFactorHelp(f)
			return
		}
		fmt.Fprintf(os.Stderr, "teep help: unknown topic %q\n\n", args[0])
		printOverview()
	}
}

// printOverview prints the top-level help message.
func printOverview() {
	fmt.Print(`TEE Proof (teep) — TEE attestation verifier and E2EE proxy for AI providers

Usage:
  teep serve      [flags]                          Start the HTTP proxy server.
  teep verify     PROVIDER --model MODEL [flags]   Fetch and print attestation report.
  teep self-check                                  Verify this binary's build provenance.
  teep version                                     Print version information.
  teep help       [topic]                          Show detailed help for a topic.

Global flags:
  --log-level LEVEL   Set log verbosity: debug, info, warn, error (default: info).

Help topics:
  serve        Detailed documentation for the serve command.
  verify       Detailed documentation for the verify command.
  self-check   Explain the self-check build provenance factors.
  tiers        Explain the verification tier scoring system.
  factors      List all verification factors with full descriptions.
  measurements TDX measurement allowlist configuration guide.
  <factor>     Show details for a single factor (e.g. teep help tls_key_binding).

Environment variables:
  TEEP_CONFIG        Path to TOML config file.
  TEEP_LISTEN_ADDR   Override listen address (default: 127.0.0.1:8337).
  TEEP_API_KEY       Optional local API key required on inference endpoints (Authorization: Bearer <key>).
  TEEP_ALLOWED_HOSTS Optional comma-separated Host header allowlist enforced on all routes.
  VENICE_API_KEY     Venice AI API key.
  NEARAI_API_KEY     NEAR AI API key (used by neardirect and nearcloud providers).
  NANOGPT_API_KEY    NanoGPT API key.
  PHALA_API_KEY      Phala Cloud API key.
  CHUTES_API_KEY     Chutes API key.
  TINFOIL_API_KEY    Tinfoil API key (used by tinfoil_v3_cloud).
`)
}

// printServeHelp prints detailed help for the serve command.
func printServeHelp() {
	fmt.Print(`teep serve — Start the HTTP proxy server

Usage:
  teep serve [flags]

The proxy activates every provider whose API key is configured (via TOML or
environment variable). Supported providers: venice, neardirect, nearcloud,
nanogpt, phalacloud, chutes, tinfoil_v3_cloud, tinfoil_v3_direct (disabled:
Tinfoil's enclave hosts do not answer attestation requests, observed
2026-11-12; use tinfoil_v3_cloud). All active providers are served
simultaneously from a single proxy instance.

Clients send requests to http://127.0.0.1:8337/v1/chat/completions (or the
address set by TEEP_LISTEN_ADDR) using the same format as the OpenAI API.
Model names must include the provider prefix: provider:model

  venice:e2ee-glm-5-3-flash
  neardirect:Qwen/Qwen3-VL-30B-A3B-Instruct
  chutes:deepseek-ai/DeepSeek-V3-0324-TEE
  tinfoil_v3_cloud:meta-llama/Llama-4-Scout-17B-16E-Instruct

The proxy:
  1. Parses the model prefix to determine the upstream provider.
  2. Fetches and verifies TEE attestation for the provider.
  3. Caches verified authorizations. Providers with attested TLS key binding
     reuse an authorization while its attested identity and required keys
     remain valid; other providers expire cached authorizations after 1 hour.
  4. When E2EE is enabled and attestation passes, encrypts the request and
     decrypts the response using the provider's attested E2EE protocol
     (secp256k1 ECDH + AES-256-GCM, Ed25519/X25519 + XChaCha20-Poly1305 or
     ChaCha20-Poly1305, ML-KEM-768 + ChaCha20-Poly1305, or HPKE X25519 +
     AES-256-GCM).
  5. Strips the provider prefix and forwards the request to the provider.

Configuration is loaded from the TOML file at $TEEP_CONFIG. Each provider
section specifies the base URL, API key, and whether E2EE is enabled.
Optional top-level api_key / api_key_env (or TEEP_API_KEY) protects inference
endpoints with Authorization: Bearer <key>. Optional top-level allowed_hosts
(or TEEP_ALLOWED_HOSTS) enforces exact Host header matching on all routes to
block DNS rebinding. Built-in cross-origin protection rejects cross-site
browser POST requests on all routes. teep serve logs a warning at startup if
neither option is configured on loopback, or if either option is missing on a
non-loopback TEEP_LISTEN_ADDR.

Example TOML:
  api_key_env = "TEEP_API_KEY"
  allowed_hosts = ["localhost:8337", "127.0.0.1:8337"]

  [providers.venice]
  base_url = "https://api.venice.ai"
  api_key_env = "VENICE_API_KEY"
  e2ee = true

  [providers.chutes]
  api_key_env = "CHUTES_API_KEY"

Flags:
  --offline           Skip external verification (Intel PCS, AMD KDS,
                      NVIDIA NRAS, Sigstore/Rekor, Proof of Cloud, and
                      compose-manager GitHub checks). Certificate
                      Transparency stays enforced using the embedded log list.
  --log-level LEVEL   Set log verbosity: debug, info, warn, error (default: info).
`)
}

// printVerifyHelp prints detailed help for the verify command.
func printVerifyHelp() {
	fmt.Print(`teep verify — Fetch and print a TEE attestation verification report

Usage:
  teep verify PROVIDER --model MODEL [flags]

PROVIDER:
  venice, neardirect, nearcloud, nanogpt, phalacloud, chutes,
  tinfoil_v3_cloud, tinfoil_v3_direct (disabled)

Connects to the specified provider's attestation endpoint, fetches the TEE
attestation for the given model, and runs all verification factors. The
report is printed to stdout; log messages go to stderr.

Required flags:
  --model MODEL     Model name as known to the provider.

Optional flags:
  --capture DIR     Save all HTTP traffic to DIR for archival. Creates a
                    timestamped subdirectory with raw response bodies and
                    metadata. Use --reverify to re-verify from a capture.
  --reverify DIR    Re-verify attestation from a previously captured directory.
                    All HTTP traffic is served from saved responses. E2EE
                    connectivity test is skipped (no live server). Prints a
                    header (teep version and commit, capture time,
                    verification time) and the new report, then compares the
                    report with the captured one. Prints a difference to
                    stderr and exits 1. The provider must be configured; the
                    API key can be a placeholder.
  --offline         Skip external verification (Intel PCS collateral,
                    AMD KDS, NVIDIA NRAS, Sigstore/Rekor, Proof of Cloud
                    registry, compose-manager GitHub checks, and live E2EE
                    probes). Certificate Transparency stays enforced using
                    the embedded log list, and PPID is still extracted locally.
  --update-config   Write observed TDX measurements to the config file at
                    $TEEP_CONFIG. Adds values to [providers.X.policy] with
                    deduplication. Creates a .bak backup of the original file.
  --config-out PATH Write updated config to PATH instead of $TEEP_CONFIG.
                    Implies --update-config behavior.
  --log-level LEVEL Set log verbosity: debug, info, warn, error (default: info).

Exit codes:
  0   All enforced factors passed (or no factors are enforced).
  1   At least one enforced factor failed, a fatal error occurred, or a
      re-verified report differs from the captured one.

Examples:
  teep verify venice --model e2ee-glm-5-3-p
  teep verify neardirect --model qwen2.5-72b-instruct --capture ./captures
  teep verify --reverify ./captures/neardirect_qwen2.5-72b-instruct_20260404_120000
  teep verify nearcloud --model Qwen/Qwen3.5-122B-A10B --log-level debug
  teep verify venice --model e2ee-glm-5-3-flash --update-config

See 'teep help tiers' for how factors are scored, 'teep help factors'
for descriptions of all verification factors, or 'teep help measurements'
for TDX measurement allowlist configuration.
`)
}

// printMeasurementsHelp prints documentation about TDX measurement allowlists.
func printMeasurementsHelp() {
	fmt.Print(`TDX Measurement Allowlists
==========================

Teep can enforce allowlists for TDX measurement registers: MRSEAM, MRTD, and
RTMR0 through RTMR2. These registers identify the TDX module, virtual firmware,
and measured boot chain of a CVM. Without allowlists, teep trusts the TDX
quote structure without verifying that specific software was booted.

RTMR3 is verified separately by replaying the event log and does not need an
allowlist.

Quickstart: Bootstrap Allowlists from Observed Values
------------------------------------------------------

  1. Run verification and save observed values to your config:

       teep verify venice --model e2ee-glm-5-3-flash --update-config

     This writes the observed MRSEAM, MRTD, and RTMR0-2 values to
     [providers.venice.policy] in $TEEP_CONFIG, with deduplication.

  2. To write to a different file instead of $TEEP_CONFIG:

       teep verify venice --model e2ee-glm-5-3-flash --config-out ./teep.toml

  3. Run against additional models to capture all deployment classes:

       teep verify venice --model e2ee-glm-5-3-p --update-config

     New values are appended and deduplicated.

  4. Review the generated config and cross-check against canonical sources
     (see below), then deploy.

Configuration
-------------

Measurement allowlists are configured in TOML policy sections:

  # Global policy (applies to all providers without per-provider overrides)
  [policy]
  mrseam_allow = ["49b66faa..."]
  mrtd_allow = ["b24d3b24..."]
  rtmr0_allow = ["0cb94dba..."]
  rtmr1_allow = ["c0445b70..."]
  rtmr2_allow = ["56462c01..."]

  # Per-provider policy (overrides global for this provider)
  [providers.venice.policy]
  mrseam_allow = ["49b66faa..."]
  mrtd_allow = ["b24d3b24..."]

Merge order: per-provider TOML > global TOML > Go-coded defaults.
Each allowlist field is resolved independently.

Register Reference
------------------

MRSEAM — Intel TDX Module Identity
  Identifies the TDX module version. Values are published by Intel at:
    github.com/intel/confidential-computing.tdx.tdx-module (release notes)
  Also curated by Tinfoil at:
    github.com/tinfoilsh/tinfoil-python
  Does not vary with provider, hardware config, or guest image.

MRTD — Virtual Firmware (TD) Image
  Measures the guest firmware (OVMF) binary. Deterministic for a given dstack
  OS image version. Does not vary with CPU count, memory, or GPU config.
  Compute from source:
    dstack-mr measure  (from github.com/Dstack-TEE/dstack)
  Reproducible builds:
    github.com/Dstack-TEE/meta-dstack
    github.com/nearai/private-ml-sdk

RTMR0 — Hardware Configuration
  Measures vCPU count, memory size, GPU count, and PCI configuration.
  Varies per deployment class. Must be either provider-published or observed
  and pinned.
  Compute with exact hardware params:
    dstack-mr measure --cpu N --memory SIZE --num-gpus G

RTMR1 — Kernel and Boot Loader
  Measures the Linux kernel binary. Deterministic for a given dstack image
  build, but may vary across fleet if multiple image versions are deployed.
  Compute from source:
    dstack-mr measure  (from github.com/Dstack-TEE/dstack)

RTMR2 — Root Filesystem and Command Line
  Measures the kernel command line, initrd, and rootfs. Varies with rootfs
  configuration per deployment class.
  Compute from source:
    dstack-mr measure  (from github.com/Dstack-TEE/dstack)

RTMR3 — Runtime Events (not allowlisted)
  Computed from compose hash, instance ID, key provider, and other runtime
  events. Verified by replaying the event log. No manual pinning needed.

For full details see docs/measurement_allowlists.md and
docs/attestation_gaps/dstack_integrity.md.
`)
}

// printTiersHelp prints documentation about the 4-tier scoring system.
func printTiersHelp() {
	fmt.Print("Verification Tiers\n")
	fmt.Print(strings.Repeat("=", 19) + "\n\n")

	fmt.Printf("teep evaluates TEE attestation using up to %d factors organized into %d tiers.\n", len(factorRegistry), len(tierRegistry))
	fmt.Print(`Each factor produces a result: PASS, FAIL, or SKIP. Factors marked
[ENFORCED] in the report will cause the proxy to refuse requests when
they fail.

`)

	for _, tier := range tierRegistry {
		fmt.Printf("%s\n", tier.Label)
		fmt.Print(strings.Repeat("-", len(tier.Label)) + "\n")
		fmt.Print(wrapText(tier.Description, 0, 76) + "\n\n")

		fmt.Print("  Factors:\n")
		for i, f := range factorRegistry {
			if f.Tier == tier.Number {
				fmt.Printf("    %2d. %-30s %s\n", i+1, f.Name, f.Summary)
			}
		}
		fmt.Println()
	}

	fmt.Print(`Default enforced factors: all factors NOT listed in allow_fail. Factors
in the allow_fail list may fail without blocking. The default allow_fail list
can be overridden globally or per-provider in the TOML config file.

Run 'teep help factors' for full descriptions, or 'teep help <factor>'
for a single factor.
`)
}

// printFactorsHelp prints all factors with full descriptions.
func printFactorsHelp() {
	fmt.Print("Verification Factors\n")
	fmt.Print(strings.Repeat("=", 20) + "\n\n")

	currentTier := 0
	for i, f := range factorRegistry {
		if f.Tier != currentTier {
			currentTier = f.Tier
			tier := tierRegistry[currentTier-1]
			fmt.Printf("%s\n\n", tier.Label)
		}
		fmt.Printf("  %2d. %s\n", i+1, f.Name)
		fmt.Print(wrapText(f.Description, 6, 76) + "\n\n")
	}
}

// printFactorHelp prints detailed help for a single factor.
func printFactorHelp(f factorInfo) {
	tier := tierRegistry[f.Tier-1]
	fmt.Printf("%s (%s)\n", f.Name, tier.Label)
	fmt.Print(strings.Repeat("-", len(f.Name)+len(tier.Label)+3) + "\n\n")
	fmt.Print(wrapText(f.Description, 0, 76) + "\n")
}

// printSelfCheckHelp prints detailed help for the self-check command.
func printSelfCheckHelp() {
	fmt.Print(`teep self-check — Verify this binary's build provenance

Usage:
  teep self-check

Checks the teep binary's own build metadata using Go's embedded build info
and ldflags-injected version data. No network access required.

Factors:
  build_info     debug.ReadBuildInfo() succeeded                 [ENFORCED]
  vcs_revision   VCS commit hash is embedded                     [ENFORCED]
  vcs_clean      Binary was built from a clean working tree      [ALLOWED]
  version_set    Version was set via ldflags (not "dev")         [ALLOWED]
  commit_set     Commit was set via ldflags, matches vcs.revision [ALLOWED]
  module_path    Module path matches github.com/13rac1/teep      [ENFORCED]
  go_version     Go version is embedded                          [ENFORCED]

Exit code 1 if any enforced factor fails.

Examples:
  make self-check       Build and run self-check.
  teep self-check       Run self-check on the current binary.
  teep version          Print one-line version string.
`)
}

// wrapText wraps text to the given width with the given indent. Each line
// is prefixed with indent spaces. Words are not broken.
func wrapText(text string, indent, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}

	prefix := strings.Repeat(" ", indent)
	maxLineLen := width - indent

	var b strings.Builder
	lineLen := 0

	for i, word := range words {
		wLen := len(word)
		if i == 0 {
			b.WriteString(prefix)
			b.WriteString(word)
			lineLen = wLen
			continue
		}
		if lineLen+1+wLen > maxLineLen {
			b.WriteByte('\n')
			b.WriteString(prefix)
			b.WriteString(word)
			lineLen = wLen
		} else {
			b.WriteByte(' ')
			b.WriteString(word)
			lineLen += 1 + wLen
		}
	}

	return b.String()
}
