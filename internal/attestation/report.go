package attestation

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"filippo.io/edwards25519"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
)

// Status is the result of a single verification factor check.
type Status uint8

const (
	// Pass means the factor was checked and the check succeeded.
	Pass Status = iota
	// Fail means the factor was checked and the check failed.
	Fail
	// Skip means the factor was not applicable or data was unavailable.
	Skip
	// NotApplicable means the factor does not apply to this provider's
	// attestation format. Distinct from Skip: NotApplicable factors are
	// excluded from the score denominator and never promoted to Fail.
	NotApplicable
)

// String returns a human-readable label for the status.
func (s Status) String() string {
	switch s {
	case Pass:
		return "PASS"
	case Fail:
		return "FAIL"
	case Skip:
		return "SKIP"
	case NotApplicable:
		return "N/A"
	default:
		return "UNKNOWN"
	}
}

// Tier constants for grouping verification factors in reports.
const (
	TierCore        = "Tier 1: Core Attestation"
	TierBinding     = "Tier 2: Binding & Crypto"
	TierSupplyChain = "Tier 3: Supply Chain & Channel Integrity"
	TierGateway     = "Tier 4: Gateway Attestation"
)

// Factor name constants.
const (
	FactorNonceMatch        = "nonce_match"
	FactorTEEQuotePresent   = "tee_quote_present"
	FactorTEEQuoteStructure = "tee_quote_structure"
	FactorTEECertChain      = "tee_cert_chain"
	FactorTEEQuoteSignature = "tee_quote_signature"
	FactorTEEDebugDisabled  = "tee_debug_disabled"
	FactorTEEMeasurement    = "tee_measurement"
	FactorTEEHardwareConfig = "tee_hardware_config"
	FactorTEEBootConfig     = "tee_boot_config"
	FactorSigningKeyPresent = "signing_key_present"
	FactorResponseSchema    = "response_schema"

	// FactorEvidenceVerified fails when teep fetched attestation evidence and
	// never ran a verifier over it. It is not in KnownFactors, so it cannot be
	// placed in an allow_fail list. SEE: unverifiedEvidence.
	FactorEvidenceVerified     = "evidence_verified"
	FactorTEEReportData        = "tee_reportdata_binding"
	FactorIntelPCSCollateral   = "intel_pcs_collateral"
	FactorTEETCBCurrent        = "tee_tcb_current"
	FactorTEETCBNotRevoked     = "tee_tcb_not_revoked"
	FactorNvidiaPayloadPresent = "nvidia_payload_present"
	FactorNvidiaSignature      = "nvidia_signature"
	FactorNvidiaClaims         = "nvidia_claims"
	FactorNvidiaClientNonce    = "nvidia_nonce_client_bound"
	FactorNvidiaNRAS           = "nvidia_nras_verified"
	FactorE2EECapable          = "e2ee_capable"
	FactorE2EEUsable           = "e2ee_usable"
	FactorACIKeyCustody        = "aci_key_custody"
	FactorACIKeysetBinding     = "aci_keyset_binding"
	FactorACISessionVerified   = "aci_session_verified"
	FactorACISessionHost       = "aci_session_host_attested"

	FactorACIRequestTransformationVerified = "aci_request_transformation_verified"
	FactorACIX25519Derivation              = "aci_x25519_derivation"

	FactorACIReceiptVerified   = "aci_receipt_verified"
	FactorACIBackendNamed      = "aci_backend_named"
	FactorTLSKeyBinding        = "tls_key_binding"
	FactorCPUGPUChain          = "cpu_gpu_chain"
	FactorNVSwitchBinding      = "nvswitch_binding"
	FactorMeasuredWeights      = "measured_model_weights"
	FactorBuildTransparency    = "build_transparency_log"
	FactorComponentRecognition = "component_recognition"
	FactorProviderSigner       = "provider_signer_recognition"
	FactorComponentSignature   = "component_signature_recognition"
	FactorCPUIDRegistry        = "cpu_id_registry"
	FactorComposeBinding       = "compose_binding"
	FactorSigstoreVerify       = "sigstore_verification"
	FactorSigstoreCode         = "sigstore_code_verified"
	FactorEventLogIntegrity    = "event_log_integrity"
	FactorCMQuote              = "compose_manager_quote"
	FactorCMTCB                = "compose_manager_tcb"
	FactorCMActions            = "compose_manager_actions"
	FactorGWNonceMatch         = "gateway_nonce_match"
	FactorGWQuotePresent       = "gateway_tee_quote_present"
	FactorGWQuoteStructure     = "gateway_tee_quote_structure"
	FactorGWCertChain          = "gateway_tee_cert_chain"
	FactorGWQuoteSignature     = "gateway_tee_quote_signature"
	FactorGWDebugDisabled      = "gateway_tee_debug_disabled"
	FactorGWMeasurement        = "gateway_tee_measurement"
	FactorGWHardwareConfig     = "gateway_tee_hardware_config"
	FactorGWBootConfig         = "gateway_tee_boot_config"
	FactorGWReportData         = "gateway_tee_reportdata_binding"
	FactorGWComposeBinding     = "gateway_compose_binding"
	FactorGWCPUIDRegistry      = "gateway_cpu_id_registry"
	FactorGWEventLogIntegrity  = "gateway_event_log_integrity"
	FactorGWTCBCurrent         = "gateway_tee_tcb_current"
	FactorGWTCBNotRevoked      = "gateway_tee_tcb_not_revoked"
)

// FactorResult records the outcome of one verification factor.
type FactorResult struct {
	Name     string `json:"name"`
	Status   Status `json:"status"`
	Detail   string `json:"detail"`
	Enforced bool   `json:"enforced"` // from policy config
	Tier     string `json:"tier"`
	Deferred bool   `json:"deferred,omitempty"` // true = post-report-build evaluation; Skip not promoted to Fail
}

// VerificationReport holds the factor-by-factor results of an attestation
// verification run. Produced by BuildReport.
type VerificationReport struct {
	// AttestedModel is the model name that the report attests, set only
	// when it is not the requested Model; AttestedModelMatch is "contains"
	// or "differs" (SEE: RawAttestation.ModelNameMatch).
	AttestedModel      string `json:"attested_model,omitempty"`
	AttestedModelMatch string `json:"attested_model_match,omitempty"`

	Title              string            `json:"title,omitempty"` // header label; defaults to "Attestation Report"
	Provider           string            `json:"provider"`
	Model              string            `json:"model"`
	Timestamp          time.Time         `json:"timestamp"`
	Factors            []FactorResult    `json:"factors"`
	Passed             int               `json:"passed"`
	Failed             int               `json:"failed"`
	Skipped            int               `json:"skipped"`
	EnforcedFailed     int               `json:"enforced_failed"`
	AllowedFailed      int               `json:"allowed_failed"`
	NotApplicableCount int               `json:"not_applicable"`
	Metadata           map[string]string `json:"metadata,omitempty"`

	// TLSKeyFP and TLSAuthority identify the attested inference transport.
	// NEAR cloud binds the gateway; its backend fingerprint remains separate
	// model evidence. These fields are internal and excluded from report JSON.
	TLSKeyFP     string `json:"-"`
	TLSAuthority string `json:"-"`

	// E2EEBindingFactor names the factor whose REPORTDATA binding covers the
	// key clients encrypt to. Empty means FactorTEEReportData.
	//
	// DANGER: a gateway provider binds that key in the gateway REPORTDATA, so
	// the core factor fails and E2EE must not read it. Selecting the tier by
	// "core evidence absent" instead would let a gateway binding authorise a
	// model endpoint's key for a provider that attests both.
	// SEE: ReportInput.E2EEKeyBoundByGateway.
	E2EEBindingFactor string `json:"-"`

	// BackendFormat is the attestation format of the verified response. The
	// proxy passes it with a cached signing key, so an encryptor that is
	// defined for one format refuses a key of another. Internal; excluded
	// from report JSON.
	BackendFormat BackendFormat `json:"-"`

	// ACI holds ACI/1-specific keyset, session, and receipt state.
	// It is nil for non-ACI formats. Internal; excluded from report JSON.
	ACI *ACIReportState `json:"-"`
}

// Blocked returns true if any enforced factor has failed. When Blocked is true,
// the proxy must refuse to forward the request or perform E2EE.
func (r *VerificationReport) Blocked() bool {
	for _, f := range r.Factors {
		if f.Status == Fail && f.Enforced {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of the report. Factors and Metadata are copied so
// mutations to the clone do not affect the original (or vice-versa). Use this
// before calling MarkE2EEUsable to avoid racing with concurrent readers of
// a cached report.
func (r *VerificationReport) Clone() *VerificationReport {
	if r == nil {
		return nil
	}
	dst := *r
	dst.Factors = make([]FactorResult, len(r.Factors))
	copy(dst.Factors, r.Factors)
	if r.Metadata != nil {
		dst.Metadata = make(map[string]string, len(r.Metadata))
		maps.Copy(dst.Metadata, r.Metadata)
	}
	dst.ACI = r.ACI.Clone()
	return &dst
}

// BlockedFactors returns the names and details of every enforced factor that
// has failed. The slice is nil when Blocked() would return false.
func (r *VerificationReport) BlockedFactors() []FactorResult {
	var out []FactorResult
	for _, f := range r.Factors {
		if f.Status == Fail && f.Enforced {
			out = append(out, f)
		}
	}
	return out
}

// AllowedFailedFactors returns the factors that failed but are allowed to
// fail by policy, so they do not block the request. Callers log these: an
// allowed failure is the only signal that a factor stopped holding, and
// without it the failure is silent (SEE: AGENTS.md, "Fail loudly, not
// silently").
func (r *VerificationReport) AllowedFailedFactors() []FactorResult {
	var out []FactorResult
	for _, f := range r.Factors {
		if f.Status == Fail && !f.Enforced {
			out = append(out, f)
		}
	}
	return out
}

// ReportDataBindingPassed returns true if the tee_reportdata_binding factor
// passed. Without this, a MITM can substitute the enclave public key, so the
// client encrypts to the attacker. E2EE must never be activated unless this
// returns true.
func (r *VerificationReport) ReportDataBindingPassed() bool {
	want := r.E2EEBindingFactor
	if want == "" {
		want = FactorTEEReportData
	}
	for _, f := range r.Factors {
		if f.Name == want {
			return f.Status == Pass
		}
	}
	return false
}

// FinalizeE2EEProbe applies a standalone diagnostic to the merged report.
// A skipped test can no longer satisfy an enforced requirement.
func (r *VerificationReport) FinalizeE2EEProbe(result *E2EETestResult) {
	r.applyProbeFactors(result, "", true)
}

// MarkACIReceipt updates deferred ACI receipt and request-transformation checks
// from a probe outcome. Keeps each factor's enforcement and never replaces a
// completed check.
func (r *VerificationReport) MarkACIReceipt(t *E2EETestResult, noProbe string) {
	r.applyProbeFactors(t, noProbe, false)
}

// MarkE2EEUsable updates the e2ee_usable factor to Pass after a successful
// E2EE roundtrip in the proxy path. Counters are recomputed from the full
// factor list to avoid desync. This must only be called when E2EE was
// actually used for a live request and the response was successfully
// decrypted.
func (r *VerificationReport) MarkE2EEUsable(detail string) {
	for i := range r.Factors {
		if r.Factors[i].Name == FactorE2EEUsable {
			if r.Factors[i].Status == Skip {
				r.Factors[i].Status = Pass
				r.Factors[i].Detail = detail
				r.recomputeCounters()
			}
			return
		}
	}
}

// MarkE2EENotProbed sets the detail of the deferred e2ee_usable factor, for
// a model whose endpoint the verify probe does not cover. The factor stays a
// deferred, enforced Skip: teep did not check it, and the report counts it
// as skipped. It changes only a deferred Skip, so a recorded Pass or Fail is
// never replaced. It changes r in place; call Clone first on a report that
// other readers share.
func (r *VerificationReport) MarkE2EENotProbed(detail string) {
	for i := range r.Factors {
		f := &r.Factors[i]
		if f.Name == FactorE2EEUsable {
			if f.Status == Skip && f.Deferred {
				f.Detail = detail
			}
			return
		}
	}
}

// MarkE2EEFailed demotes the e2ee_usable factor to Fail after a post-relay
// decryption failure. This is the counterpart to MarkE2EEUsable and keeps
// the report consistent with sticky E2EE failure blocking. Counters are
// recomputed from the full factor list.
func (r *VerificationReport) MarkE2EEFailed(detail string) {
	for i := range r.Factors {
		if r.Factors[i].Name == FactorE2EEUsable {
			if r.Factors[i].Status != Fail {
				r.Factors[i].Status = Fail
				r.Factors[i].Detail = detail
				r.recomputeCounters()
			}
			return
		}
	}
}

// TransportIdentity returns the report's strict attested transport identity.
func (r *VerificationReport) TransportIdentity() (tlsct.TransportIdentity, error) {
	return tlsct.NewTransportIdentity(r.TLSAuthority, r.TLSKeyFP)
}

// ProjectCapturedProbe returns a display-only clone of r with the
// non-replayable canonical ACI live probe factors evaluated against the
// recorded live outcome. Replay itself never credits recorded passes; capture
// self-check and --reverify use this clone only to verify that every
// re-verified evidence factor matches the saved live report.
func (r *VerificationReport) ProjectCapturedProbe(live *E2EETestResult) *VerificationReport {
	if r == nil || live == nil || r.ACI == nil || r.ACI.Compatibility {
		return r
	}
	dst := r.Clone()
	changed := false
	for i := range dst.Factors {
		f := &dst.Factors[i]
		if f.Status == NotApplicable || f.Name != FactorE2EEUsable {
			continue
		}
		next := evalE2EEUsable(&ReportInput{E2EETest: live})[0]
		f.Status, f.Detail, f.Deferred = next.Status, next.Detail, false
		if f.Status == Skip && f.Enforced {
			f.Status = Fail
			f.Detail += " (enforced)"
		}
		changed = true
	}
	if changed {
		dst.recomputeCounters()
	}
	blockedNoProbe := dst.Blocked() && !live.Attempted && live.Err == nil && live.Receipt == nil
	for i := range dst.Factors {
		f := &dst.Factors[i]
		if f.Status == NotApplicable {
			continue
		}
		switch f.Name {
		case FactorACIReceiptVerified:
			var next FactorResult
			if blockedNoProbe {
				next = aciReceiptFactor(nil, "no probe: the report blocks inference requests")
			} else {
				next = aciReceiptFactor(live, "")
			}
			f.Status, f.Detail, f.Deferred = next.Status, next.Detail, next.Deferred
			changed = true
		case FactorACIRequestTransformationVerified:
			var next FactorResult
			if blockedNoProbe {
				next = aciTransformationFactor(nil, "no probe: the report blocks inference requests")
			} else {
				next = aciTransformationFactor(live, "")
			}
			f.Status, f.Detail, f.Deferred = next.Status, next.Detail, next.Deferred
			changed = true
		}
	}
	if changed {
		dst.recomputeCounters()
	}
	return dst
}

func (r *VerificationReport) applyProbeFactors(result *E2EETestResult, noProbe string, updateE2EE bool) {
	changed := false
	isCompat := r.ACI != nil && r.ACI.Compatibility
	for i := range r.Factors {
		f := &r.Factors[i]
		switch f.Name {
		case FactorACIReceiptVerified, FactorACIRequestTransformationVerified:
			if isCompat && updateE2EE && f.Status == Skip {
				next := compatibilityResponse(f.Name, result)
				f.Status, f.Detail = next.Status, next.Detail
				changed = true
				continue
			}
			if f.Status != Skip || !f.Deferred {
				continue
			}
			var next FactorResult
			if f.Name == FactorACIReceiptVerified {
				next = aciReceiptFactor(result, noProbe)
			} else {
				next = aciTransformationFactor(result, noProbe)
			}
			f.Status, f.Detail, f.Deferred = next.Status, next.Detail, next.Deferred
			changed = true
		case FactorE2EEUsable:
			if !updateE2EE || !f.Deferred {
				continue
			}
			next := evalE2EEUsable(&ReportInput{E2EETest: result})[0]
			f.Status, f.Detail, f.Deferred = next.Status, next.Detail, false
			if f.Status == Skip && f.Enforced {
				f.Status = Fail
				f.Detail += " (enforced)"
			}
			changed = true
		}
	}
	if changed {
		r.recomputeCounters()
	}
}

// recomputeCounters recalculates all summary counters from the Factors slice.
// Called after any post-build factor mutation to prevent counter desync.
func (r *VerificationReport) recomputeCounters() {
	passed, failed, skipped, notApplicable := 0, 0, 0, 0
	enforcedFailed, allowedFailed := 0, 0
	for _, f := range r.Factors {
		switch f.Status {
		case Pass:
			passed++
		case Fail:
			failed++
			if f.Enforced {
				enforcedFailed++
			} else {
				allowedFailed++
			}
		case Skip:
			skipped++
		case NotApplicable:
			notApplicable++
		}
	}
	r.Passed = passed
	r.Failed = failed
	r.Skipped = skipped
	r.EnforcedFailed = enforcedFailed
	r.AllowedFailed = allowedFailed
	r.NotApplicableCount = notApplicable
}

// E2EETestResult holds the outcome of a live E2EE test inference.
type E2EETestResult struct {
	// Attempted is true when the E2EE test was started (encryption, request
	// construction, or HTTP exchange was attempted). It does not imply a
	// response was successfully received — check Err for the outcome.
	Attempted bool
	// NoAPIKey is true when the test was skipped because no API key was available.
	NoAPIKey bool
	// APIKeyEnv is the name of the environment variable for this provider's API key.
	APIKeyEnv string
	// Err is non-nil when the test failed (request error, unencrypted response fields, decryption error).
	Err error
	// Detail is a human-readable summary of the test outcome.
	Detail string
	// KeyType is the canonical E2EE key type derived from the attestation
	// (e.g. "ecdsa", "ed25519", "ml-kem-768").
	KeyType string
	// Receipt is the result of the ACI/1 receipt check of the probe
	// response (aci_receipt_verified). Nil when the probe did not reach the
	// receipt check.
	Receipt *ACIReceiptResult
	// NoReceiptCheck, when set, says why a probe that ran did not check
	// the receipt (aci_receipt_verified stays a deferred Skip with it).
	NoReceiptCheck string
	// RecordedTransformationFailure preserves a failed check on replay.
	RecordedTransformationFailure bool
}

// ACIReceiptResult is the result of the cryptographic check of the ACI/1
// as "unknown" rather than passed through verbatim, since SigningAlgo is
// provider-supplied and flows into on-disk manifests.
var knownSigningAlgos = map[string]bool{
	"ecdsa":       true,
	"ed25519":     true,
	"ml-kem-768":  true,
	"secp256k1":   true,
	"x25519-hpke": true,
}

// E2EEKeyType returns the canonical E2EE key-type string for the attestation.
// Returns "" when no signing key is present.
// When SigningAlgo is absent, the type is inferred from key length as a
// key length; this is informational only and must not be used for
// security decisions.
func (r *RawAttestation) E2EEKeyType() string {
	if r.ACICanonicalReport && r.ACIV21Key != "" {
		return "x25519-v2.1"
	}
	if r.SigningKey == "" {
		return ""
	}
	if r.SigningAlgo != "" {
		if knownSigningAlgos[r.SigningAlgo] {
			return r.SigningAlgo
		}
		return "unknown"
	}
	// Infer from key length (informational only).
	if len(r.SigningKey) == 64 {
		return "ed25519"
	}
	return "ecdsa"
}

// ReportInput bundles all inputs to BuildReport. Adding a new verification
// result type (e.g. AMD SEV-SNP) means adding a field here — no existing
// call sites change because unset fields default to nil.
type ReportInput struct {
	Provider          string
	Model             string
	Raw               *RawAttestation
	Nonce             Nonce
	AllowFail         []string
	Policy            MeasurementPolicy
	Inventory         ComposeInventory
	SupplyChainPolicy *SupplyChainPolicy

	TDX        *TDXVerifyResult
	SEV        *SEVVerifyResult
	Nvidia     *NvidiaVerifyResult
	NvidiaNRAS *NvidiaVerifyResult
	PoC        *PoCResult
	Compose    *ComposeBindingResult
	Sigstore   []SigstoreResult
	Rekor      []RekorProvenance

	// ComposeManager is the verification of the compose-manager quote and
	// action log of a NEAR model entry. Nil for other formats.
	ComposeManager *ComposeManagerResult

	// Gateway fields — populated by providers that attest an API gateway in
	// front of the model endpoint. The gateway is a separate principal: its
	// evidence proves what the intermediary is, never what ran the model.
	GatewayTDX      *TDXVerifyResult
	GatewaySEV      *SEVVerifyResult
	GatewayPoC      *PoCResult
	GatewayNonceHex string // echoed request_nonce from gateway response
	GatewayNonce    Nonce  // nonce we sent to the gateway
	GatewayCompose  *ComposeBindingResult
	GatewaySource   *GatewaySourceResult // GatewaySources.Check; nil unless the gateway policy sets a compose template
	GatewayEventLog []EventLogEntry
	GatewayPolicy   MeasurementPolicy // separate measurement allowlists for gateway CVM (GW-M-04)

	// ACIKeyset holds the result of Venice ACI/1 workload keyset
	// verification. Nil for non-ACI/1 providers/formats.
	ACIKeyset *ACIKeysetResult

	// ACISessions holds the audit of the attested sessions for the
	// canonical ACI/1 report. Nil for other formats.
	ACISessions *ACISessionResult

	// TinfoilSC holds Tinfoil-specific Sigstore supply chain results.
	// Nil for non-Tinfoil providers.
	TinfoilSC *TinfoilSupplyChainResult

	// E2EETest is the result of a live E2EE test inference. Nil when
	// the provider is not E2EE-capable or the test was not attempted.
	E2EETest *E2EETestResult

	// E2EEConfigured includes encrypted standalone probes even when the
	// operator disables E2EE for proxy traffic. If E2EETest is nil
	// and the request will use E2EE, e2ee_usable
	// reports "pending live test" instead of "not configured".
	E2EEConfigured bool

	// Inapplicable maps factor names to reasons they don't apply to this
	// provider's attestation format. Nil uses DefaultInapplicableFactors.
	Inapplicable InapplicableFactors

	// ProviderUsesTLSBinding declares that the provider performs live TLS
	// channel binding. When true, evalTLSKeyBinding fails closed if
	// TLSFingerprint is empty (instead of skipping for E2EE providers).
	ProviderUsesTLSBinding bool

	// RequireGatewayAttestation declares that this route requires a verified
	// gateway TDX or SEV-SNP result regardless of BackendFormat.
	RequireGatewayAttestation bool

	// E2EEKeyBoundByGateway declares that the gateway REPORTDATA covers the
	// key clients encrypt to, so ReportDataBindingPassed reads the gateway
	// factor. Set it only for a provider whose E2EE key comes from the
	// gateway document: tinfoil_v3_cloud takes its HPKE key from the router's
	// hash-bound crypto_material.
	E2EEKeyBoundByGateway bool
}

// ---------------------------------------------------------------------------
// evaluatorFunc — each verification factor is a function of this type.
// ---------------------------------------------------------------------------

// evaluatorFunc evaluates one or more verification factors against the input.
type evaluatorFunc func(in *ReportInput) []FactorResult

// factor is a convenience constructor for a single-element []FactorResult.
func factor(tier, name string, status Status, detail string) []FactorResult {
	return []FactorResult{{Tier: tier, Name: name, Status: status, Detail: detail}}
}

// BuildReport runs verification factors against the input and returns a
// complete VerificationReport. The AllowFail field lists factors that are
// allowed to fail without blocking. Every other factor is enforced.
// Pass DefaultAllowFail for production use.
// Gateway factors are included only for nearcloud.
func BuildReport(in *ReportInput) *VerificationReport {
	allowFailSet := make(map[string]bool, len(in.AllowFail)+1)
	for _, name := range in.AllowFail {
		allowFailSet[name] = true
	}
	if allowOfflineSEVGatewayMeasurement(in) {
		allowFailSet[FactorGWMeasurement] = true
	}

	inapplicable := in.Inapplicable
	if inapplicable == nil {
		slog.Warn("BuildReport called without Inapplicable; applying default")
		inapplicable = DefaultInapplicableFactors()
	}

	evaluators := buildEvaluators(in.GatewayTDX != nil || in.GatewaySEV != nil)
	var factors []FactorResult
	for _, eval := range evaluators {
		for _, f := range eval(in) {
			f.Enforced = !allowFailSet[f.Name]
			factors = append(factors, f)
		}
	}

	// Override inapplicable factors before Skip→Fail promotion.
	for i := range factors {
		if reason, ok := inapplicable[factors[i].Name]; ok {
			factors[i].Status = NotApplicable
			factors[i].Detail = reason
		}
	}

	// Appended after both the allow_fail pass and the inapplicable override, so
	// neither can reach it. FactorEvidenceVerified is also absent from
	// KnownFactors, which makes config validation reject an attempt to list it.
	unlistedIdentityOnly := in.Raw != nil && in.Raw.BackendFormat == FormatACI1 && in.ACIKeyset != nil && in.ACIKeyset.Err == nil && in.ACIKeyset.UnlistedIdentityOnly
	key, keyID := authenticatedACIV21Key(in, factors, unlistedIdentityOnly)
	if unverified := unverifiedEvidence(in, key); len(unverified) > 0 {
		slog.Error("attestation evidence supplied without a verification result",
			"provider", in.Provider, "evidence", unverified)
		factors = append(factors, FactorResult{
			Tier: TierCore, Name: FactorEvidenceVerified, Status: Fail, Enforced: true,
			Detail: "evidence fetched but never verified: " + strings.Join(unverified, ", "),
		})
	}

	// Promote Skip → Fail for enforced factors.
	// Deferred factors (e.g. e2ee_usable) stay Skip because they can only
	// be evaluated via a live roundtrip — promoting them to Fail would
	// block the very request needed to prove they work. Post-relay
	// enforcement reports failures instead.
	for i := range factors {
		if factors[i].Status == Skip && factors[i].Enforced && !factors[i].Deferred {
			factors[i].Status = Fail
			factors[i].Detail += " (enforced)"
		}
	}

	passed, failed, skipped, notApplicable := 0, 0, 0, 0
	enforcedFailed, allowedFailed := 0, 0
	for _, f := range factors {
		switch f.Status {
		case Pass:
			passed++
		case Fail:
			failed++
			if f.Enforced {
				enforcedFailed++
			} else {
				allowedFailed++
			}
		case Skip:
			skipped++
		case NotApplicable:
			notApplicable++
		}
	}

	tlsKeyFP, tlsAuthority := "", ""
	attestedModel, attestedMatch := "", ""
	var format BackendFormat
	var aciState *ACIReportState
	if in.Raw != nil {
		tlsKeyFP = in.Raw.TransportTLSFingerprint
		tlsAuthority = in.Raw.TransportTLSAuthority
		format = in.Raw.BackendFormat
		if in.Raw.ModelNameMatch != "" {
			attestedModel, attestedMatch = in.Raw.Model, in.Raw.ModelNameMatch
		}
		if format == FormatACI1 {
			aciState = &ACIReportState{
				Compatibility:        in.Raw.IsACICompatibility(),
				unlistedIdentityOnly: unlistedIdentityOnly,
				KeysetNotAfter:       in.Raw.ACIKeysetNotAfter,
				V2Permitted:          in.Raw.ACICanonicalReport && in.Raw.ACIV2Permitted,
				V21Key:               key,
				V21KeyID:             keyID,
			}
			if in.Raw.ACICanonicalReport {
				aciState.KeysetDigest = in.Raw.ACIWorkloadKeysetDigest
				aciState.ReceiptKeys = slices.Clone(in.Raw.ACIReceiptKeys)
				if in.ACISessions != nil && in.ACISessions.Err == nil {
					aciState.PinnedSessions = slices.Clone(in.ACISessions.Pinned)
					for _, s := range aciState.PinnedSessions {
						aciState.SessionIDs = append(aciState.SessionIDs, s.ID)
					}
				}
			}
		}
	}

	return &VerificationReport{
		AttestedModel:      attestedModel,
		AttestedModelMatch: attestedMatch,
		Provider:           in.Provider,
		Model:              in.Model,
		Timestamp:          time.Now(),
		Factors:            factors,
		Passed:             passed,
		Failed:             failed,
		Skipped:            skipped,
		EnforcedFailed:     enforcedFailed,
		AllowedFailed:      allowedFailed,
		NotApplicableCount: notApplicable,
		Metadata:           buildMetadata(in),
		TLSKeyFP:           tlsKeyFP,
		TLSAuthority:       tlsAuthority,
		E2EEBindingFactor:  e2eeBindingFactor(in),
		BackendFormat:      format,
		ACI:                aciState,
	}
}

// e2eeBindingFactor names the factor that authorises E2EE for this provider.
func e2eeBindingFactor(in *ReportInput) string {
	if in.E2EEKeyBoundByGateway {
		return FactorGWReportData
	}
	return FactorTEEReportData
}

// unverifiedEvidence names raw attestation evidence the caller supplied
// without a matching verification result.
//
// DANGER: a missing gateway result removes the whole gateway tier. The tier is
// built only when a result is present, so a verifier that is never run leaves
// no factor at all — the report is shorter and every remaining factor passes.
// Core evidence is not checked here: evalTEEParseDependent already fails closed
// on a nil core result. A provider that excused every core factor could still
// hide an unverified core quote behind allow_fail — no provider does today, and
// covering it means teaching every test that pairs a raw quote with no verifier.
// TODO: cover core evidence once the report tests supply realistic pairs.
//
// teep verify and teep serve assemble reports through separate code paths, and
// this catches a verifier wired into one and not the other.
// SEE: verifyGatewaySEV and verifyGatewayTDX in internal/proxy and internal/verify.
func unverifiedEvidence(in *ReportInput, v21Key string) []string {
	if in.Raw == nil {
		return nil
	}
	var missing []string
	if in.E2EEConfigured && in.Raw.ACICanonicalReport && !in.Raw.ACIV2Permitted && v21Key == "" {
		missing = append(missing, "canonical ACI keyset does not permit v2 and has no authenticated v2.1 key")
	}
	if in.Inventory.Err != nil {
		missing = append(missing, "compose service images")
	}
	if in.Raw.GatewayIntelQuote != "" && in.GatewayTDX == nil {
		missing = append(missing, "gateway_intel_quote")
	}
	if len(in.Raw.GatewaySEVReportBytes) > 0 && in.GatewaySEV == nil {
		missing = append(missing, "gateway_sev_report")
	}
	// ACI/1 waives the core tee_* factors on the premise that the gateway
	// tier carries the CPU evidence. A response that omits the gateway quote
	// would build no gateway tier and leave nothing enforced that needs a
	// quote, so require a verified gateway TDX result whenever the format is
	// ACI/1 — independent of the parser's own empty-quote rejection.
	if in.Raw.BackendFormat == FormatACI1 && in.GatewayTDX == nil {
		missing = append(missing, "aci_gateway_quote")
	}
	if in.RequireGatewayAttestation && in.GatewayTDX == nil && in.GatewaySEV == nil {
		missing = append(missing, "gateway_attestation_quote")
	}
	return missing
}

// SupplyChainSEVResult returns the SEV result that describes the enclave the
// attestation document came from.
//
// A gateway provider carries its report in the gateway fields, so the core
// result is nil and the signed reference values describe the gateway. Both
// report paths must choose the same way: teep verify and teep serve assemble
// reports through separate code, and a difference here makes the two disagree
// about the same document.
func SupplyChainSEVResult(core, gateway *SEVVerifyResult) *SEVVerifyResult {
	if core != nil {
		return core
	}
	return gateway
}

func buildEvaluators(includeGateway bool) []evaluatorFunc {
	evals := []evaluatorFunc{
		// Tier 1: Core Attestation
		evalNonceMatch,
		evalTEEQuotePresent,
		evalTEEParseDependent,
		evalTEEMeasurement,
		evalTEEHardwareConfig,
		evalTEEBootConfig,
		evalSigningKeyPresent,
		evalResponseSchema,
		// Tier 2: Binding & Crypto
		evalTEEReportDataBinding,
		evalIntelPCSCollateral,
		evalTEETCBCurrent,
		evalTEETCBNotRevoked,
		evalNvidiaPayloadPresent,
		evalNvidiaSignature,
		evalNvidiaClaims,
		evalNvidiaClientNonceBound,
		evalNvidiaNRASVerified,
		evalE2EECapable,
		evalE2EEUsable,
		evalACIKeyCustody,
		evalACIBackendNamed,
		evalACISessionVerified,
		evalACISessionHost,
		evalACIReceiptVerified,
		evalACITransformation,
		evalACIX25519Derivation,
		evalACIKeysetBinding,
		// Tier 3: Supply Chain & Channel Integrity
		evalTLSKeyBinding,
		evalCPUGPUChain,
		evalNVSwitchBinding,
		evalMeasuredModelWeights,
		evalBuildTransparencyLog,
		evalComponentRecognition,
		evalProviderSignerRecognition,
		evalComponentSignatureRecognition,
		evalCPUIDRegistry,
		evalComposeBinding,
		evalSigstoreVerification,
		evalSigstoreCodeVerified,
		evalEventLogIntegrity,
		evalComposeManagerQuote,
		evalComposeManagerTCB,
		evalComposeManagerActions,
	}
	if includeGateway {
		evals = append(evals,
			evalGatewayNonceMatch,
			evalGatewayQuotePresent,
			evalGatewayParseDependent,
			evalGatewayMeasurement,
			evalGatewayHardwareConfig,
			evalGatewayBootConfig,
			evalGatewayReportDataBinding,
			evalGatewayComposeBinding,
			evalGatewayCPUIDRegistry,
			evalGatewayEventLogIntegrity,
			evalGatewayTCBCurrent,
			evalGatewayTCBNotRevoked,
		)
	}
	return evals
}

// ---------------------------------------------------------------------------
// Tier 1: Core Attestation evaluators
// ---------------------------------------------------------------------------

// aciNoEchoDetail is the detail of the nonce factors for a gateway-variant
// ACI/1 response. The variant echoes no nonce, so the factors fail; the
// client nonce is checked only by gateway_tee_reportdata_binding and, in GPU
// evidence, by nvidia_nonce_client_bound.
const aciNoEchoDetail = "no echoed nonce; freshness rests on gateway_tee_reportdata_binding"

// NonceSourceNotEchoed is the NonceSource that the Chutes parser sets for
// the Chutes evidence response, which echoes no nonce. nonce_match fails for
// it with noEchoDetail; the client nonce is checked by tee_reportdata_binding and,
// in GPU evidence, by nvidia_nonce_client_bound.
const NonceSourceNotEchoed = "not_echoed"

// noEchoDetail is the detail of nonce_match for NonceSourceNotEchoed.
const noEchoDetail = "no echoed nonce; freshness rests on tee_reportdata_binding"

// NonceSourceAttestedBody is the NonceSource of a nonce stated only in
// attested_body (whose RSA-PKCS1v15-SHA256 signature under the entry's
// quote-bound certificate key teep does not yet verify) and not bound by
// REPORTDATA[0:32] (the Chutes evidence that NanoGPT relays). nonce_match
// fails for it.
const NonceSourceAttestedBody = "attested_body"

func evalNonceMatch(in *ReportInput) []FactorResult {
	// Only the Chutes parser sets NonceSourceAttestedBody; some formats copy
	// nonce_source from the response, so the format decides.
	if in.Raw.BackendFormat == FormatChutes && in.Raw.NonceSource == NonceSourceAttestedBody {
		return factor(TierCore, FactorNonceMatch, Fail, "nonce stated in an unverified body; no quote binds it")
	}
	if in.Raw.Nonce == "" {
		if in.Raw.ACIGatewayVariant || in.Raw.ACICanonicalReport {
			return factor(TierCore, FactorNonceMatch, Fail, aciNoEchoDetail)
		}
		// Only the Chutes parser sets NonceSourceNotEchoed; some formats
		// copy nonce_source from the response, so the format decides.
		if in.Raw.BackendFormat == FormatChutes && in.Raw.NonceSource == NonceSourceNotEchoed {
			return factor(TierCore, FactorNonceMatch, Fail, noEchoDetail)
		}
		return factor(TierCore, FactorNonceMatch, Fail, "nonce field absent from attestation response")
	}
	if subtle.ConstantTimeCompare([]byte(in.Raw.Nonce), []byte(in.Nonce.Hex())) != 1 {
		return factor(TierCore, FactorNonceMatch, Fail, fmt.Sprintf("nonce mismatch: got %q, want %q", truncHex(in.Raw.Nonce), truncHex(in.Nonce.Hex())))
	}
	detail := fmt.Sprintf("nonce matches (%d hex chars)", len(in.Raw.Nonce))
	if in.Raw.NonceSource != "" {
		detail += fmt.Sprintf(" (%s-supplied)", in.Raw.NonceSource)
	}
	return factor(TierCore, FactorNonceMatch, Pass, detail)
}
func evalTEEQuotePresent(in *ReportInput) []FactorResult {
	if in.Raw.IntelQuote != "" {
		return factor(TierCore, FactorTEEQuotePresent, Pass, fmt.Sprintf("TDX quote present (%d hex chars)", len(in.Raw.IntelQuote)))
	}
	if len(in.Raw.SEVReportBytes) > 0 {
		return factor(TierCore, FactorTEEQuotePresent, Pass, fmt.Sprintf("SEV-SNP report present (%d bytes)", len(in.Raw.SEVReportBytes)))
	}
	return factor(TierCore, FactorTEEQuotePresent, Fail, "no TEE attestation evidence (no intel_quote or sev_report)")
}
func evalTEEParseDependent(in *ReportInput) []FactorResult {
	switch {
	case in.TDX != nil:
		return evalTDXParseDependent(in)
	case in.SEV != nil:
		return evalSEVParseDependent(in)
	default:
		return []FactorResult{
			{Tier: TierCore, Name: FactorTEEQuoteStructure, Status: Fail, Detail: "no TEE quote/report available to parse"},
			{Tier: TierCore, Name: FactorTEECertChain, Status: Fail, Detail: "no TEE quote/report available; cannot verify cert chain"},
			{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Fail, Detail: "no TEE quote/report available; cannot verify signature"},
			{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Fail, Detail: "no TEE quote/report available; cannot check debug flag"},
		}
	}
}

func evalTDXParseDependent(in *ReportInput) []FactorResult {
	if in.TDX.ParseErr != nil {
		return []FactorResult{
			{Tier: TierCore, Name: FactorTEEQuoteStructure, Status: Fail, Detail: fmt.Sprintf("TDX quote parse failed: %v", in.TDX.ParseErr)},
			{Tier: TierCore, Name: FactorTEECertChain, Status: Skip, Detail: "quote parse failed; cert chain not extracted"},
			{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Skip, Detail: "quote parse failed; signature not verified"},
			{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Skip, Detail: "quote parse failed; debug flag not checked"},
		}
	}

	results := []FactorResult{tdxQuoteStructure(in)}

	if in.TDX.CertChainErr != nil {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Fail, Detail: fmt.Sprintf("cert chain verification failed: %v", in.TDX.CertChainErr)})
	} else {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Pass, Detail: "certificate chain valid (Intel root CA)"})
	}

	if in.TDX.SignatureErr != nil {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Fail, Detail: fmt.Sprintf("quote signature invalid: %v", in.TDX.SignatureErr)})
	} else {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Pass, Detail: "quote signature verified"})
	}

	if in.TDX.DebugEnabled {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Fail, Detail: "TD_ATTRIBUTES debug bit is set — this is a debug enclave; do not trust for production"})
	} else {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Pass, Detail: "debug bit is 0 (production enclave)"})
	}

	return results
}

func evalSEVParseDependent(in *ReportInput) []FactorResult {
	if in.SEV.ParseErr != nil {
		return []FactorResult{
			{Tier: TierCore, Name: FactorTEEQuoteStructure, Status: Fail, Detail: fmt.Sprintf("SEV-SNP report parse failed: %v", in.SEV.ParseErr)},
			{Tier: TierCore, Name: FactorTEECertChain, Status: Skip, Detail: "SEV-SNP report parse failed; cert chain not verified"},
			{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Skip, Detail: "SEV-SNP report parse failed; signature not verified"},
			{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Skip, Detail: "SEV-SNP report parse failed; debug flag not checked"},
		}
	}

	measHex := hex.EncodeToString(in.SEV.Measurement)
	results := []FactorResult{
		{Tier: TierCore, Name: FactorTEEQuoteStructure, Status: Pass,
			Detail: fmt.Sprintf("valid SEV-SNP report, measurement: %s...", prefixHex(measHex))},
	}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.SEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; VCEK cert chain not verified: %v", in.SEV.FetchErr)})
	case in.SEV.CertChainErr != nil:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Fail,
			Detail: fmt.Sprintf("VCEK cert chain verification failed: %v", in.SEV.CertChainErr)})
	case in.SEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Pass,
			Detail: "certificate chain valid (AMD root CA)"})
	default:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEECertChain, Status: Skip,
			Detail: "offline mode; VCEK cert chain not verified (requires AMD KDS)"})
	}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.SEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; SEV-SNP report signature not verified: %v", in.SEV.FetchErr)})
	case in.SEV.SignatureErr != nil:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP report signature invalid: %v", in.SEV.SignatureErr)})
	case in.SEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Pass,
			Detail: "SEV-SNP report signature verified"})
	default:
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEQuoteSignature, Status: Skip,
			Detail: "offline mode; SEV-SNP report signature not verified (requires AMD KDS)"})
	}

	if in.SEV.DebugEnabled {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Fail,
			Detail: "SEV-SNP guest policy debug bit is set; do not trust for production"})
	} else {
		results = append(results, FactorResult{Tier: TierCore, Name: FactorTEEDebugDisabled, Status: Pass,
			Detail: "debug bit is 0 (production guest)"})
	}

	return results
}

// tdxQuoteStructure evaluates the tee_quote_structure factor — structural
// validity only. Measurement policy checks are handled by the dedicated
// tee_measurement, tee_hardware_config, and tee_boot_config factors.
// Precondition: in.TDX.ParseErr == nil.
func tdxQuoteStructure(in *ReportInput) FactorResult {
	mrtdHex := hex.EncodeToString(in.TDX.MRTD)

	detail := fmt.Sprintf("valid %s structure", tdxQuoteVersion(in.TDX))
	if len(mrtdHex) >= 16 {
		detail = fmt.Sprintf("valid %s, MRTD: %s...", tdxQuoteVersion(in.TDX), mrtdHex[:16])
	}
	return FactorResult{Tier: TierCore, Name: FactorTEEQuoteStructure, Status: Pass, Detail: detail}
}

// hasCoreQuote reports whether the provider supplied evidence about the
// endpoint that runs the model. A gateway-only provider supplies none, so a
// core factor that would otherwise be satisfied by gateway-derived supply
// chain results must fail instead: the result describes the intermediary.
func hasCoreQuote(in *ReportInput) bool {
	return in.TDX != nil || in.SEV != nil
}

func evalTEEMeasurement(in *ReportInput) []FactorResult {
	// Tinfoil supply chain: code measurements verified via Sigstore predicate.
	if in.TinfoilSC != nil && hasCoreQuote(in) {
		if in.TinfoilSC.CodeMatch {
			return factor(TierCore, FactorTEEMeasurement, Pass, in.TinfoilSC.CodeMatchDetail)
		}
		if in.TinfoilSC.CodeMatchErr != nil {
			return factor(TierCore, FactorTEEMeasurement, Fail,
				fmt.Sprintf("Sigstore code measurement mismatch: %v", in.TinfoilSC.CodeMatchErr))
		}
		// Sigstore verification was attempted but code match not set — fall through to policy.
	}

	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXMeasurement(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVMeasurement(in)
	default:
		return factor(TierCore, FactorTEEMeasurement, Skip, "no parseable TEE quote/report; cannot check measurements")
	}
}

func evalTDXMeasurement(in *ReportInput) []FactorResult {
	if !in.Policy.HasMRTDPolicy() && !in.Policy.HasMRSeamPolicy() {
		return factor(TierCore, FactorTEEMeasurement, Skip, "no MRSEAM/MRTD measurement policy configured")
	}

	mrtdHex := hex.EncodeToString(in.TDX.MRTD)
	mrSeamHex := hex.EncodeToString(in.TDX.MRSeam)

	if in.Policy.HasMRTDPolicy() && !containsAllowlist(in.Policy.MRTDAllow, mrtdHex) {
		return factor(TierCore, FactorTEEMeasurement, Fail,
			fmt.Sprintf("MRTD not in policy allowlist: %s...", prefixHex(mrtdHex)))
	}
	if in.Policy.HasMRSeamPolicy() && !containsAllowlist(in.Policy.MRSeamAllow, mrSeamHex) {
		return factor(TierCore, FactorTEEMeasurement, Fail,
			fmt.Sprintf("MRSEAM not in policy allowlist: %s...", prefixHex(mrSeamHex)))
	}

	var matched string
	switch {
	case in.Policy.HasMRTDPolicy() && in.Policy.HasMRSeamPolicy():
		matched = "MRTD/MRSEAM"
	case in.Policy.HasMRTDPolicy():
		matched = "MRTD"
	default:
		matched = "MRSEAM"
	}
	return factor(TierCore, FactorTEEMeasurement, Pass, matched+" policy matched")
}

func evalSEVMeasurement(in *ReportInput) []FactorResult {
	if !in.Policy.HasMRTDPolicy() {
		return factor(TierCore, FactorTEEMeasurement, Skip, "no measurement policy configured")
	}
	measHex := hex.EncodeToString(in.SEV.Measurement)
	if !containsAllowlist(in.Policy.MRTDAllow, measHex) {
		return factor(TierCore, FactorTEEMeasurement, Fail,
			fmt.Sprintf("SEV-SNP launch measurement not in policy allowlist: %s...", prefixHex(measHex)))
	}
	return factor(TierCore, FactorTEEMeasurement, Pass, "SEV-SNP launch measurement policy matched")
}

func evalTEEHardwareConfig(in *ReportInput) []FactorResult {
	// Tinfoil TDX policy checks (TD_ATTRIBUTES, XFAM, RTMR3, TEE_TCB_SVN, MR registers).
	if in.TinfoilSC != nil && in.TinfoilSC.TDXPolicyDetail != "" {
		if in.TinfoilSC.TDXPolicyErr != nil {
			return factor(TierCore, FactorTEEHardwareConfig, Fail,
				fmt.Sprintf("Tinfoil TDX policy: %v", in.TinfoilSC.TDXPolicyErr))
		}
		return factor(TierCore, FactorTEEHardwareConfig, Pass, in.TinfoilSC.TDXPolicyDetail)
	}

	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXHardwareConfig(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVHardwareConfig(in)
	default:
		return factor(TierCore, FactorTEEHardwareConfig, Skip, "no parseable TEE quote/report; cannot check hardware config")
	}
}

func evalTDXHardwareConfig(in *ReportInput) []FactorResult {
	if !in.Policy.HasRTMRPolicy(0) {
		return factor(TierCore, FactorTEEHardwareConfig, Skip, "no RTMR0 measurement policy configured")
	}
	rtmrHex := hex.EncodeToString(in.TDX.RTMRs[0][:])
	if _, ok := in.Policy.RTMRAllow[0][rtmrHex]; !ok {
		return factor(TierCore, FactorTEEHardwareConfig, Fail,
			fmt.Sprintf("RTMR[0] not in policy allowlist: %s...", prefixHex(rtmrHex)))
	}
	return factor(TierCore, FactorTEEHardwareConfig, Pass, "RTMR0 policy matched")
}

func evalSEVHardwareConfig(in *ReportInput) []FactorResult {
	if in.SEV.PolicyErr != nil {
		return factor(TierCore, FactorTEEHardwareConfig, Fail,
			fmt.Sprintf("SEV-SNP guest policy validation failed: %v", in.SEV.PolicyErr))
	}
	return factor(TierCore, FactorTEEHardwareConfig, Pass,
		fmt.Sprintf("SEV-SNP guest policy valid (policy=0x%016x)", in.SEV.GuestPolicy))
}

func evalTEEBootConfig(in *ReportInput) []FactorResult {
	// Tinfoil TDX: hardware measurement match (MRTD + RTMR0).
	if in.TinfoilSC != nil && in.TDX != nil && in.TDX.ParseErr == nil {
		if in.TinfoilSC.HWMatch != "" {
			return factor(TierCore, FactorTEEBootConfig, Pass,
				fmt.Sprintf("hardware measurements matched entry %q", in.TinfoilSC.HWMatch))
		}
		if in.TinfoilSC.HWMatchErr != nil {
			return factor(TierCore, FactorTEEBootConfig, Fail,
				fmt.Sprintf("hardware measurement match: %v", in.TinfoilSC.HWMatchErr))
		}
	}

	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXBootConfig(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		// SEV-SNP uses a single launch measurement (checked by tee_measurement)
		// rather than separate boot config registers. Nothing is compared
		// here, so the factor does not apply; tee_measurement carries the
		// result.
		return factor(TierCore, FactorTEEBootConfig, NotApplicable,
			"SEV-SNP has no separate boot measurement; the launch measurement (tee_measurement) covers it")
	default:
		return factor(TierCore, FactorTEEBootConfig, Skip, "no parseable TEE quote/report; cannot check boot config")
	}
}

func evalTDXBootConfig(in *ReportInput) []FactorResult {
	if !in.Policy.HasRTMRPolicy(1) && !in.Policy.HasRTMRPolicy(2) {
		return factor(TierCore, FactorTEEBootConfig, Skip, "no RTMR1/RTMR2 measurement policy configured")
	}
	for _, i := range []int{1, 2} {
		if !in.Policy.HasRTMRPolicy(i) {
			continue
		}
		rtmrHex := hex.EncodeToString(in.TDX.RTMRs[i][:])
		if _, ok := in.Policy.RTMRAllow[i][rtmrHex]; !ok {
			return factor(TierCore, FactorTEEBootConfig, Fail,
				fmt.Sprintf("RTMR[%d] not in policy allowlist: %s...", i, prefixHex(rtmrHex)))
		}
	}
	return factor(TierCore, FactorTEEBootConfig, Pass, "RTMR1/RTMR2 policy matched")
}
func evalSigningKeyPresent(in *ReportInput) []FactorResult {
	if in.Raw.SigningKey == "" {
		return factor(TierCore, FactorSigningKeyPresent, Fail, "signing_key field absent from attestation response")
	}
	return factor(TierCore, FactorSigningKeyPresent, Pass, fmt.Sprintf("enclave pubkey present (%s...)", in.Raw.SigningKey[:min(10, len(in.Raw.SigningKey))]))
}

func evalResponseSchema(in *ReportInput) []FactorResult {
	unknown := in.Raw.UnknownFields
	if in.ACISessions != nil && len(in.ACISessions.UnknownFields) > 0 {
		unknown = append(slices.Clone(unknown), in.ACISessions.UnknownFields...)
	}
	missing := in.Raw.MissingFields
	if len(unknown) == 0 && len(missing) == 0 {
		return factor(TierCore, FactorResponseSchema, Pass,
			"attestation response matches expected schema")
	}
	var parts []string
	if len(unknown) > 0 {
		parts = append(parts, fmt.Sprintf("unknown fields: %q", unknown))
	}
	if len(missing) > 0 {
		parts = append(parts, fmt.Sprintf("missing fields: %q", missing))
	}
	return factor(TierCore, FactorResponseSchema, Fail, strings.Join(parts, "; "))
}

// ---------------------------------------------------------------------------
// Tier 2: Binding & Crypto evaluators
// ---------------------------------------------------------------------------

func evalTEEReportDataBinding(in *ReportInput) []FactorResult {
	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXReportDataBinding(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVReportDataBinding(in)
	default:
		return factor(TierBinding, FactorTEEReportData, Fail,
			"no parseable TEE quote/report; REPORTDATA binding cannot be verified")
	}
}

func evalTDXReportDataBinding(in *ReportInput) []FactorResult {
	if in.Raw.SigningKey == "" {
		return factor(TierBinding, FactorTEEReportData, Fail, "enclave public key absent; REPORTDATA binding cannot be verified")
	}
	if in.TDX.ReportDataBindingErr != nil {
		return factor(TierBinding, FactorTEEReportData, Fail, fmt.Sprintf("REPORTDATA binding failed: %v", in.TDX.ReportDataBindingErr))
	}
	if in.TDX.ReportDataBindingDetail != "" {
		return factor(TierBinding, FactorTEEReportData, Pass, in.TDX.ReportDataBindingDetail)
	}
	return factor(TierBinding, FactorTEEReportData, Fail, "no REPORTDATA verifier configured for this provider")
}

func evalSEVReportDataBinding(in *ReportInput) []FactorResult {
	if in.Raw.SigningKey == "" {
		return factor(TierBinding, FactorTEEReportData, Fail, "enclave public key absent; REPORTDATA binding cannot be verified")
	}
	if in.SEV.ReportDataBindingErr != nil {
		return factor(TierBinding, FactorTEEReportData, Fail, fmt.Sprintf("REPORTDATA binding failed: %v", in.SEV.ReportDataBindingErr))
	}
	if in.SEV.ReportDataBindingDetail != "" {
		return factor(TierBinding, FactorTEEReportData, Pass, in.SEV.ReportDataBindingDetail)
	}
	return factor(TierBinding, FactorTEEReportData, Fail, "no REPORTDATA verifier configured for this provider")
}
func evalIntelPCSCollateral(in *ReportInput) []FactorResult {
	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		// TDX: check Intel PCS collateral.
	case in.SEV != nil:
		return factor(TierBinding, FactorIntelPCSCollateral, Skip,
			"SEV-SNP uses AMD KDS; Intel PCS not applicable")
	default:
		return factor(TierBinding, FactorIntelPCSCollateral, Skip, "no parseable TEE quote/report")
	}
	if in.TDX.TcbStatus != "" {
		return factor(TierBinding, FactorIntelPCSCollateral, Pass,
			fmt.Sprintf("Intel PCS collateral fetched (TCB status: %s)", in.TDX.TcbStatus))
	}
	if in.TDX.CollateralErr != nil {
		return factor(TierBinding, FactorIntelPCSCollateral, Skip,
			fmt.Sprintf("Intel PCS collateral fetch failed: %v", in.TDX.CollateralErr))
	}
	return factor(TierBinding, FactorIntelPCSCollateral, Skip, "offline mode; Intel PCS collateral not fetched")
}
func evalTEETCBCurrent(in *ReportInput) []FactorResult {
	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXTCB(in.TDX, TierBinding, FactorTEETCBCurrent, true, "")
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVTCBCurrent(in)
	default:
		return factor(TierBinding, FactorTEETCBCurrent, Skip, "no parseable TEE quote/report; TCB not extracted")
	}
}

// evalTDXTCB evaluates Intel PCS TCB currency (checkCurrent == true) or
// revocation (checkCurrent == false) for a parsed TDX quote. Online TDX
// verification checks the PCK revocation list before publishing a TcbStatus,
// so any collateral error or missing/unknown online status fails closed.
func evalTDXTCB(q *TDXVerifyResult, tier, name string, checkCurrent bool, scope string) []FactorResult {
	prefix := ""
	if scope != "" {
		prefix = scope + " "
	}
	if q.CollateralErr != nil {
		return factor(tier, name, Fail,
			fmt.Sprintf("%sIntel PCS collateral verification failed: %v", prefix, q.CollateralErr))
	}
	if q.offline {
		if checkCurrent && len(q.TeeTCBSVN) > 0 {
			return factor(tier, name, Skip,
				fmt.Sprintf("%sTEE_TCB_SVN: %s (offline; Intel PCS collateral not fetched)", prefix, hex.EncodeToString(q.TeeTCBSVN)))
		}
		return factor(tier, name, Skip, prefix+"offline; Intel PCS collateral not fetched")
	}
	advisories := ""
	if len(q.AdvisoryIDs) > 0 {
		advisories = fmt.Sprintf(" (advisories: %s)", strings.Join(q.AdvisoryIDs, ", "))
	}
	switch q.TcbStatus {
	case pcs.TcbComponentStatusUpToDate:
		if checkCurrent {
			return factor(tier, name, Pass, fmt.Sprintf("%sTCB is UpToDate per Intel PCS%s", prefix, advisories))
		}
		return factor(tier, name, Pass, fmt.Sprintf("%sTCB status %s is not Revoked; PCK passed Intel revocation checks", prefix, q.TcbStatus))
	case pcs.TcbComponentStatusRevoked:
		return factor(tier, name, Fail, fmt.Sprintf("%sTCB status: Revoked — Intel revoked this TCB%s", prefix, advisories))
	case pcs.TcbComponentStatusSwHardeningNeeded,
		pcs.TcbComponentStatusConfigurationNeeded,
		pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded,
		pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded:
		if checkCurrent {
			return factor(tier, name, Fail,
				fmt.Sprintf("%sTCB status: %s — software or configuration mitigations required%s", prefix, q.TcbStatus, advisories))
		}
		return factor(tier, name, Pass, fmt.Sprintf("%sTCB status %s is not Revoked; PCK passed Intel revocation checks", prefix, q.TcbStatus))
	case pcs.TcbComponentStatusOutOfDate,
		pcs.TcbComponentStatusOutOfDateConfigurationNeeded:
		if checkCurrent {
			return factor(tier, name, Fail,
				fmt.Sprintf("%sTCB status: %s — firmware has known vulnerabilities%s", prefix, q.TcbStatus, advisories))
		}
		return factor(tier, name, Pass, fmt.Sprintf("%sTCB status %s is not Revoked; PCK passed Intel revocation checks", prefix, q.TcbStatus))
	default:
		return factor(tier, name, Fail, fmt.Sprintf("%smissing or unknown Intel PCS TCB status %q", prefix, q.TcbStatus))
	}
}

func evalSEVTCBCurrent(in *ReportInput) []FactorResult {
	if in.SEV.TCBErr != nil {
		return factor(TierBinding, FactorTEETCBCurrent, Fail,
			fmt.Sprintf("SEV-SNP TCB below minimum: %v", in.SEV.TCBErr))
	}
	tcb := in.SEV.CurrentTCB
	return factor(TierBinding, FactorTEETCBCurrent, Pass,
		fmt.Sprintf("SEV-SNP TCB meets minimums (bl=0x%02x tee=0x%02x snp=0x%02x ucode=0x%02x)",
			tcb.BlSpl, tcb.TeeSpl, tcb.SnpSpl, tcb.UcodeSpl))
}

func evalTEETCBNotRevoked(in *ReportInput) []FactorResult {
	switch {
	case in.TDX != nil && in.TDX.ParseErr == nil:
		return evalTDXTCB(in.TDX, TierBinding, FactorTEETCBNotRevoked, false, "")
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVTCBNotRevoked(in)
	default:
		return factor(TierBinding, FactorTEETCBNotRevoked, Skip, "no parseable TEE quote/report")
	}
}

func evalSEVTCBNotRevoked(in *ReportInput) []FactorResult {
	if in.SEV.TCBErr != nil {
		return factor(TierBinding, FactorTEETCBNotRevoked, Fail,
			fmt.Sprintf("SEV-SNP TCB validation failed: %v", in.SEV.TCBErr))
	}
	return factor(TierBinding, FactorTEETCBNotRevoked, Pass,
		"SEV-SNP TCB at or above minimum thresholds; AMD CRL not checked")
}
func evalNvidiaPayloadPresent(in *ReportInput) []FactorResult {
	if in.Raw.NvidiaPayload != "" {
		return factor(TierBinding, FactorNvidiaPayloadPresent, Pass, fmt.Sprintf("NVIDIA payload present (%d chars)", len(in.Raw.NvidiaPayload)))
	}
	if len(in.Raw.GPUEvidence) > 0 {
		return factor(TierBinding, FactorNvidiaPayloadPresent, Pass, fmt.Sprintf("GPU evidence present (%d GPUs, SPDM format)", len(in.Raw.GPUEvidence)))
	}
	return factor(TierBinding, FactorNvidiaPayloadPresent, Fail, "nvidia_payload field is absent from attestation response")
}
func evalNvidiaSignature(in *ReportInput) []FactorResult {
	if in.Nvidia == nil {
		if in.Raw.NvidiaPayload == "" && len(in.Raw.GPUEvidence) == 0 {
			return factor(TierBinding, FactorNvidiaSignature, Skip, "no NVIDIA payload to verify")
		}
		return factor(TierBinding, FactorNvidiaSignature, Fail, "NVIDIA verification was not attempted")
	}
	if !in.Nvidia.SignaturesVerified || in.Nvidia.SignatureErr != nil {
		return factor(TierBinding, FactorNvidiaSignature, Fail, "NVIDIA evidence was not verified: "+nvidiaFailureCause(in.Nvidia))
	}
	return factor(TierBinding, FactorNvidiaSignature, Pass, nvidiaSignatureDetail(in.Nvidia))
}

// nvidiaFailureCause names why NVIDIA evidence did not verify: the signature
// error, else the error that stopped the verification before the
// signatures, else that no signature was checked.
func nvidiaFailureCause(r *NvidiaVerifyResult) string {
	switch {
	case r.SignatureErr != nil:
		return r.SignatureErr.Error()
	case r.ClaimsErr != nil:
		return r.ClaimsErr.Error() + "; no signature was checked"
	default:
		return "no signature was checked"
	}
}
func evalNvidiaClaims(in *ReportInput) []FactorResult {
	if in.Nvidia == nil {
		if in.Raw.NvidiaPayload == "" && len(in.Raw.GPUEvidence) == 0 {
			return factor(TierBinding, FactorNvidiaClaims, Skip, "no NVIDIA payload to check")
		}
		return factor(TierBinding, FactorNvidiaClaims, Fail, "NVIDIA verification was not attempted")
	}
	if in.Nvidia.ClaimsErr != nil {
		return factor(TierBinding, FactorNvidiaClaims, Fail, fmt.Sprintf("claims invalid: %v", in.Nvidia.ClaimsErr))
	}
	if !in.Nvidia.SignaturesVerified || in.Nvidia.SignatureErr != nil {
		// Claims of evidence that did not verify prove nothing.
		return factor(TierBinding, FactorNvidiaClaims, Fail, "NVIDIA evidence was not verified; claims not checked")
	}
	if in.Nvidia.Format == "SPDM" {
		// SPDM evidence carries no claims to check: VerifyNVIDIAGPUDirect
		// checks the certificate chain, the signature and the requester
		// nonce of each GPU (nvidia_signature, nvidia_nonce_client_bound),
		// and only NRAS compares measurements (nvidia_nras_verified).
		return factor(TierBinding, FactorNvidiaClaims, NotApplicable,
			"SPDM evidence carries no claims; the measurements are compared by NRAS (nvidia_nras_verified)")
	}
	return factor(TierBinding, FactorNvidiaClaims, Pass, nvidiaClaimsDetail(in.Nvidia))
}
func evalNvidiaClientNonceBound(in *ReportInput) []FactorResult {
	if in.Nvidia == nil {
		if in.Raw.NvidiaPayload == "" && len(in.Raw.GPUEvidence) == 0 {
			return factor(TierBinding, FactorNvidiaClientNonce, Skip, "no NVIDIA payload; nonce not checked")
		}
		return factor(TierBinding, FactorNvidiaClientNonce, Skip, "NVIDIA verification not attempted")
	}
	if !in.Nvidia.SignaturesVerified || in.Nvidia.SignatureErr != nil {
		return factor(TierBinding, FactorNvidiaClientNonce, Fail,
			"the NVIDIA evidence did not verify, so it proves no nonce binding")
	}
	if in.Nvidia.Nonce == "" {
		return factor(TierBinding, FactorNvidiaClientNonce, Skip, "nonce field not found in NVIDIA payload")
	}
	if subtle.ConstantTimeCompare([]byte(in.Nvidia.Nonce), []byte(in.Nonce.Hex())) == 1 {
		return factor(TierBinding, FactorNvidiaClientNonce, Pass, nvidiaClientNonceDetail(in.Nvidia))
	}
	return factor(TierBinding, FactorNvidiaClientNonce, Fail, fmt.Sprintf(
		"NVIDIA nonce mismatch: got %q, want %q",
		truncHex(in.Nvidia.Nonce), truncHex(in.Nonce.Hex())))
}
func evalNvidiaNRASVerified(in *ReportInput) []FactorResult {
	if in.NvidiaNRAS == nil {
		if in.Raw.NvidiaPayload == "" || in.Raw.NvidiaPayload[0] != '{' {
			return factor(TierBinding, FactorNvidiaNRAS, Skip, "no EAT payload; NRAS not applicable")
		}
		return factor(TierBinding, FactorNvidiaNRAS, Skip, "offline mode; NRAS verification skipped")
	}
	if in.NvidiaNRAS.SignatureErr != nil {
		return factor(TierBinding, FactorNvidiaNRAS, Fail,
			fmt.Sprintf("NRAS JWT signature invalid: %v", in.NvidiaNRAS.SignatureErr))
	}
	if in.NvidiaNRAS.ClaimsErr != nil {
		return factor(TierBinding, FactorNvidiaNRAS, Fail,
			fmt.Sprintf("NRAS JWT claims invalid: %v", in.NvidiaNRAS.ClaimsErr))
	}
	if !in.NvidiaNRAS.OverallResult {
		return factor(TierBinding, FactorNvidiaNRAS, Fail, nrasDiagDetail(in.NvidiaNRAS))
	}
	return factor(TierBinding, FactorNvidiaNRAS, Pass, "NRAS: true (JWT verified)")
}

// nrasDiagDetail formats per-GPU diagnostic claims when NRAS overall result is false.
// When all GPUs report the same error, it deduplicates to avoid repetition.
func nrasDiagDetail(r *NvidiaVerifyResult) string {
	if len(r.GPUDiags) == 0 {
		return "NRAS result: false"
	}

	// Check if all GPUs have the same error.
	if allSameError(r.GPUDiags) {
		d := r.GPUDiags[0]
		if d.ErrorDetails != "" {
			return fmt.Sprintf("NRAS result: false; all %d GPUs: %s", len(r.GPUDiags), d.ErrorDetails)
		}
	}

	var b strings.Builder
	b.WriteString("NRAS result: false")
	for i, d := range r.GPUDiags {
		if i >= 8 {
			fmt.Fprintf(&b, "; ... and %d more GPUs", len(r.GPUDiags)-8)
			break
		}
		switch {
		case d.ErrorDetails != "":
			fmt.Fprintf(&b, "; %s: %s", d.GPUID, d.ErrorDetails)
		case d.MeasRes != "":
			fmt.Fprintf(&b, "; %s: measres=%s nonce=%t driver=%s hwmodel=%s",
				d.GPUID, d.MeasRes, d.NonceMatch, d.DriverVersion, d.HWModel)
		default:
			fmt.Fprintf(&b, "; %s: no diagnostic claims", d.GPUID)
		}
	}
	return b.String()
}

func allSameError(diags []NRASGPUDiag) bool {
	if len(diags) < 2 {
		return false
	}
	first := diags[0].ErrorDetails
	for _, d := range diags[1:] {
		if d.ErrorDetails != first {
			return false
		}
	}
	return first != ""
}

func evalE2EECapable(in *ReportInput) []FactorResult {
	switch {
	case in.Raw.SigningKey == "":
		return factor(TierBinding, FactorE2EECapable, Fail, "enclave public key absent; E2EE key exchange not possible")
	case in.Raw.ACICanonicalReport && in.Raw.ACIV21Key != "":
		if in.ACIKeyset == nil || in.ACIKeyset.Err != nil || in.ACIKeyset.ACIV21Key == "" {
			return factor(TierBinding, FactorE2EECapable, Fail, "ACI v2.1 encryption key unavailable")
		}
		return factor(TierBinding, FactorE2EECapable, Pass, "ACI v2.1 X25519 public key valid")
	case in.Raw.SigningAlgo == "ml-kem-768":
		// ML-KEM-768 post-quantum key (1184 bytes, base64-encoded).
		b, err := base64.StdEncoding.DecodeString(in.Raw.SigningKey)
		if err != nil {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("ML-KEM-768 public key invalid base64: %v", err))
		}
		if len(b) != 1184 {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("ML-KEM-768 public key wrong size: %d bytes, want 1184", len(b)))
		}
		return factor(TierBinding, FactorE2EECapable, Pass, "ML-KEM-768 public key valid (1184 bytes); post-quantum E2EE key exchange possible")
	// x25519-hpke must precede ed25519: both are 64 hex chars, but the
	// ed25519 branch uses a length-based fallback (len == 64) that would
	// incorrectly match X25519 keys when SigningAlgo is absent.
	case in.Raw.SigningAlgo == "x25519-hpke":
		// X25519 HPKE key (32 bytes = 64 hex chars).
		if _, err := hex.DecodeString(in.Raw.SigningKey); err != nil {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("enclave X25519 HPKE key invalid hex: %v", err))
		}
		if len(in.Raw.SigningKey) != 64 {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("enclave X25519 HPKE key wrong size: %d hex chars, want 64", len(in.Raw.SigningKey)))
		}
		return factor(TierBinding, FactorE2EECapable, Pass, "X25519 HPKE public key valid (32 bytes); EHBP E2EE key exchange possible")
	case in.Raw.SigningAlgo == "ed25519" || len(in.Raw.SigningKey) == 64:
		// Ed25519 key (64 hex chars).
		if err := validateEd25519Hex(in.Raw.SigningKey); err != nil {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("enclave ed25519 public key invalid: %v", err))
		}
		return factor(TierBinding, FactorE2EECapable, Pass, "enclave ed25519 public key valid; E2EE key exchange possible (ed25519)")
	default:
		// secp256k1 key (130 hex chars, uncompressed).
		if err := validateSecp256k1Hex(in.Raw.SigningKey); err != nil {
			return factor(TierBinding, FactorE2EECapable, Fail, fmt.Sprintf("enclave public key invalid: %v", err))
		}
		detail := "enclave public key is valid secp256k1 uncompressed point; E2EE key exchange possible"
		if in.Raw.SigningAlgo != "" {
			detail += fmt.Sprintf(" (%s)", in.Raw.SigningAlgo)
		}
		return factor(TierBinding, FactorE2EECapable, Pass, detail)
	}
}

func evalE2EEUsable(in *ReportInput) []FactorResult {
	if in.E2EETest == nil {
		if in.E2EEConfigured {
			return []FactorResult{{Tier: TierBinding, Name: FactorE2EEUsable, Status: Skip, Detail: "E2EE configured; pending live test", Deferred: true}}
		}
		return factor(TierBinding, FactorE2EEUsable, Skip, "E2EE not configured for this provider")
	}
	if in.E2EETest.NoAPIKey {
		env := in.E2EETest.APIKeyEnv
		if env == "" {
			env = "<unknown>"
		}
		return factor(TierBinding, FactorE2EEUsable, Skip, fmt.Sprintf("API key required ($%s)", env))
	}
	if in.E2EETest.Err != nil {
		return factor(TierBinding, FactorE2EEUsable, Fail, in.E2EETest.Err.Error())
	}
	if in.E2EETest.Attempted {
		detail := in.E2EETest.Detail
		if detail == "" {
			detail = "E2EE test inference succeeded"
		}
		return factor(TierBinding, FactorE2EEUsable, Pass, detail)
	}
	// Not attempted but no error — offline or other skip.
	detail := in.E2EETest.Detail
	if detail == "" {
		detail = "E2EE test not attempted"
	}
	return factor(TierBinding, FactorE2EEUsable, Skip, detail)
}

// The canonical REPORTDATA verifier recomputes the digest of the entire
// served keyset and checks the statement against the client nonce. A
// public key) and that the bytes form a valid point on the Ed25519 curve.
func validateEd25519Hex(s string) error {
	if len(s) != 64 {
		return fmt.Errorf("expected 64 hex chars, got %d", len(s))
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return fmt.Errorf("not valid hex: %w", err)
	}
	if _, err := new(edwards25519.Point).SetBytes(b); err != nil {
		return fmt.Errorf("not a valid ed25519 point: %w", err)
	}
	return nil
}

// validateSecp256k1Hex checks that s is 130 hex characters starting with "04"
// (uncompressed secp256k1 public key format). Full point-on-curve validation
// happens at E2EE session setup time.
func validateSecp256k1Hex(s string) error {
	if len(s) != 130 {
		return fmt.Errorf("expected 130 hex chars, got %d", len(s))
	}
	if s[:2] != "04" {
		return fmt.Errorf("must start with '04' (uncompressed), got %q", s[:2])
	}
	if _, err := hex.DecodeString(s); err != nil {
		return fmt.Errorf("not valid hex: %w", err)
	}
	return nil
}

func containsFold(value string, allowed []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	for _, entry := range allowed {
		if v == strings.ToLower(strings.TrimSpace(entry)) {
			return true
		}
	}
	return false
}

func containsFoldCT(value string, allowed []string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if subtle.ConstantTimeCompare([]byte(v), []byte(e)) == 1 {
			return true
		}
	}
	return false
}

func prefixHex(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16]
}

func truncHex(s string) string {
	if len(s) <= 16 {
		return s
	}
	return s[:16] + "..."
}

func containsAllowlist(m map[string]struct{}, v string) bool {
	_, ok := m[v]
	return ok
}

// tdxQuoteVersion returns a human-readable version string for the parsed TDX quote.
func tdxQuoteVersion(r *TDXVerifyResult) string {
	switch r.quote.(type) {
	case *pb.QuoteV4:
		return "QuoteV4"
	case *pb.QuoteV5:
		return "QuoteV5"
	default:
		return "Quote (unknown version)"
	}
}

// nvidiaSignatureDetail returns the detail string for the nvidia_signature factor.
// The NVIDIA result of a report is the local verification of an EAT payload
// or of SPDM evidence; NRAS JWT results go to nvidia_nras_verified only.
func nvidiaSignatureDetail(r *NvidiaVerifyResult) string {
	switch r.Format {
	case "EAT":
		return fmt.Sprintf("EAT: %d GPU cert chains and SPDM ECDSA P-384 signatures verified (arch: %s)", r.GPUCount, r.Arch)
	case "SPDM":
		return fmt.Sprintf("SPDM: %d GPU cert chains and ECDSA P-384 signatures verified (arch: %s)", r.GPUCount, r.Arch)
	default:
		return "signature valid"
	}
}

// nvidiaClaimsDetail returns the detail string for the nvidia_claims factor.
func nvidiaClaimsDetail(r *NvidiaVerifyResult) string {
	switch r.Format {
	case "EAT":
		// The arch and GPU count are reported by the payload; no factor
		// checks them.
		return fmt.Sprintf("EAT: top-level nonce matches the client nonce (arch reported: %s, %d GPUs)", r.Arch, r.GPUCount)
	default:
		return "claims valid"
	}
}

// nvidiaClientNonceDetail returns the detail string for a passing nvidia_nonce_client_bound.
func nvidiaClientNonceDetail(r *NvidiaVerifyResult) string {
	switch r.Format {
	case "EAT":
		return fmt.Sprintf("EAT nonce matches client nonce (%d GPUs)", r.GPUCount)
	case "SPDM":
		return fmt.Sprintf("SPDM evidence of %d GPUs answers the requester nonce derived from the client nonce and the instance key", r.GPUCount)
	default:
		return "NVIDIA nonce matches client nonce"
	}
}

// buildMetadata extracts display metadata from raw into an ordered key-value
// map. Only non-empty values are included. The map is used by formatReport
// to render the metadata block between the header and Tier 1.
func buildMetadata(in *ReportInput) map[string]string {
	m := make(map[string]string)

	if in.Raw.TEEHardware != "" {
		m["hardware"] = in.Raw.TEEHardware
	}
	if in.Raw.UpstreamModel != "" {
		m["upstream"] = in.Raw.UpstreamModel
	}
	if in.Raw.AppName != "" {
		m["app"] = in.Raw.AppName
	}
	if in.Raw.ComposeHash != "" {
		m["compose_hash"] = in.Raw.ComposeHash
	}
	if in.Raw.OSImageHash != "" {
		m["os_image"] = in.Raw.OSImageHash
	}
	if in.Raw.DeviceID != "" {
		m["device"] = in.Raw.DeviceID
	}
	if in.TDX != nil && in.TDX.PPID != "" {
		m["ppid"] = in.TDX.PPID
	}
	if in.Raw.NonceSource != "" {
		m["nonce_source"] = in.Raw.NonceSource
	}
	if in.Raw.CandidatesAvail > 0 || in.Raw.CandidatesEval > 0 {
		m["candidates"] = fmt.Sprintf("%d/%d evaluated", in.Raw.CandidatesEval, in.Raw.CandidatesAvail)
	}
	if in.Raw.EventLogCount > 0 {
		m["event_log"] = fmt.Sprintf("%d entries", in.Raw.EventLogCount)
	}

	// Include SEV-SNP measurement metadata.
	if in.SEV != nil && in.SEV.ParseErr == nil {
		m["sev_measurement"] = hex.EncodeToString(in.SEV.Measurement)
		m["sev_guest_policy"] = fmt.Sprintf("0x%016x", in.SEV.GuestPolicy)
		tcb := in.SEV.CurrentTCB
		m["sev_tcb"] = fmt.Sprintf("bl=0x%02x tee=0x%02x snp=0x%02x ucode=0x%02x",
			tcb.BlSpl, tcb.TeeSpl, tcb.SnpSpl, tcb.UcodeSpl)
	}

	// Include full TDX measurement register values so operators can
	// identify reference values for allowlist policy configuration.
	if in.TDX != nil && in.TDX.ParseErr == nil {
		if v := hex.EncodeToString(in.TDX.MRSeam); v != "" {
			m["mrseam"] = v
		}
		if v := hex.EncodeToString(in.TDX.MRTD); v != "" {
			m["mrtd"] = v
		}
		for i, rtmr := range in.TDX.RTMRs {
			if v := hex.EncodeToString(rtmr[:]); v != "" {
				m[fmt.Sprintf("rtmr%d", i)] = v
			}
		}
	}

	// Include gateway CVM measurements when present (nearcloud).
	if in.GatewayTDX != nil && in.GatewayTDX.ParseErr == nil {
		if v := hex.EncodeToString(in.GatewayTDX.MRSeam); v != "" {
			m["gateway_mrseam"] = v
		}
		if v := hex.EncodeToString(in.GatewayTDX.MRTD); v != "" {
			m["gateway_mrtd"] = v
		}
		for i, rtmr := range in.GatewayTDX.RTMRs {
			if v := hex.EncodeToString(rtmr[:]); v != "" {
				m[fmt.Sprintf("gateway_rtmr%d", i)] = v
			}
		}
	}

	// ACI/1 gateways attest the TLS pin of their own downstream hop. teep
	// never dials that domain, so the pin is reported as metadata rather
	// than verified; its integrity is covered by aci_key_custody.
	if in.Raw != nil && in.Raw.ACIDownstreamTLSDomain != "" {
		m["gateway_downstream_tls"] = fmt.Sprintf("%s spki %s",
			in.Raw.ACIDownstreamTLSDomain, in.Raw.ACIDownstreamTLSSPKI)
	}

	if len(m) == 0 {
		return nil
	}
	return m
}
