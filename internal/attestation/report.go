package attestation

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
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
	FactorACISessionVerified   = "aci_session_verified"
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

	// ACIKeysetDigest is the workload keyset digest that the gateway quote
	// binds, set only for the canonical ACI/1 report (Raw.ACICanonicalReport).
	// An inference response must serve the same X-ACI-Keyset-Digest
	// (SEE: CheckServedKeysetDigest). Internal; excluded from report JSON.
	ACIKeysetDigest string `json:"-"`

	// ACISessionIDs lists the attested sessions that passed the audit; each
	// request pins them (aci_session_ids, ACI/1 §5.3). Set only for the
	// canonical ACI/1 report.
	ACISessionIDs []string `json:"aci_session_ids,omitempty"`

	// ACIPinnedSessions holds the same sessions with their periods, for
	// receipt verification. Internal; excluded from report JSON.
	ACIPinnedSessions []ACIPinnedSession `json:"-"`

	// ACIReceiptKeys are the receipt keys of the verified keyset, for
	// receipt verification; set only for the canonical ACI/1 report.
	// ACIKeysetNotAfter is the keyset not_after (unix seconds) of every
	// ACI/1 report (ACIKeysetExpired). Internal; excluded from report JSON.
	ACIReceiptKeys    []ACIReceiptKey `json:"-"`
	ACIKeysetNotAfter int64           `json:"-"`
}

// ACIKeysetExpired reports whether r is an ACI/1 report whose workload
// keyset may no longer be used at now: its not_after is not after now, or
// it has no valid not_after. An ACI/1 keyset not_after is the lifetime of
// its keys, not an expiry of the evidence: no new request is sent under the
// keyset from its not_after on. Always false for other formats.
func (r *VerificationReport) ACIKeysetExpired(now time.Time) bool {
	if r == nil || r.BackendFormat != FormatACI1 {
		return false
	}
	return r.ACIKeysetNotAfter <= 0 || now.Unix() >= r.ACIKeysetNotAfter
}

// CheckServedKeysetDigest compares the X-ACI-Keyset-Digest header of an
// inference response with the keyset digest that the verified canonical
// ACI/1 report binds. Reports without a canonical keyset digest are not
// checked.
//
// The header is sent on every response (ACI/1 §5.2), so a missing header is
// an error. A different digest is not: §5.2 says that a changed digest
// "gates new sends until the client re-verifies according to §3.1; responses
// already in flight continue unaffected", and §3.1 lets replicas serve
// members of one renewal family with different not_after. differs reports
// it. The callers fail that response, because its receipt is signed under a
// keyset that teep has not verified, and make the next send verify again.
func CheckServedKeysetDigest(header http.Header, report *VerificationReport) (differs bool, err error) {
	if report == nil || report.ACIKeysetDigest == "" {
		return false, nil
	}
	served := header.Get("X-Aci-Keyset-Digest")
	if served == "" {
		return false, errors.New("inference response carries no X-ACI-Keyset-Digest")
	}
	return subtle.ConstantTimeCompare([]byte(served), []byte(report.ACIKeysetDigest)) != 1, nil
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
	dst.ACISessionIDs = slices.Clone(r.ACISessionIDs)
	dst.ACIPinnedSessions = slices.Clone(r.ACIPinnedSessions)
	dst.ACIReceiptKeys = slices.Clone(r.ACIReceiptKeys)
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
// the report consistent with the e2eeFailed blocking state. Counters are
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

// MarkACIReceipt sets aci_receipt_verified from the probe t that ran after
// the report was built, or, for a nil t, to a deferred Skip that states
// noProbe. It changes the factor only while it is a deferred Skip, so a
// recorded Pass or Fail is never replaced. The factor keeps its
// enforcement, and the counters are recomputed. A report without the
// factor is not changed.
func (r *VerificationReport) MarkACIReceipt(t *E2EETestResult, noProbe string) {
	for i := range r.Factors {
		f := &r.Factors[i]
		if f.Name != FactorACIReceiptVerified {
			continue
		}
		if f.Status != Skip || !f.Deferred {
			return
		}
		next := aciReceiptFactor(t, noProbe)
		f.Status, f.Detail, f.Deferred = next.Status, next.Detail, next.Deferred
		r.recomputeCounters()
		return
	}
}

// TransportIdentity returns the report's strict attested transport identity.
func (r *VerificationReport) TransportIdentity() (tlsct.TransportIdentity, error) {
	return tlsct.NewTransportIdentity(r.TLSAuthority, r.TLSKeyFP)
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
	// Searching Rekor for this manifest digest finds no entry. This
	// provider-wide exception also permits missing entries for other
	// model and gateway images. The failure is reported until teep resolves
	// a manifest to its signed index or NEAR pins the index digest.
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
	// Searching Rekor for this manifest digest finds no entry. This
	// provider-wide exception also permits missing entries for other
	// model images. The failure is reported and does not block requests
	// until teep resolves a manifest to its signed index or the provider
	// pins the index digest.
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
	// Searching Rekor for this manifest digest finds no entry. This
	// provider-wide exception also permits missing entries for other
	// model images. The failure is reported until teep resolves
	// a manifest to its signed index or NEAR pins the index digest.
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

// VeniceACIDefaultAllowFail is the default allow_fail list for the ACI/1
// models of Venice: ACIDefaultAllowFail and the two NVIDIA factors that need
// GPU evidence. Other providers that derive their ACI/1 lists from
// ACIDefaultAllowFail keep these factors enforced.
var VeniceACIDefaultAllowFail = append(slices.Clone(ACIDefaultAllowFail),
	// The Venice ACI/1 response carries gpu_evidence_omitted and no
	// nvidia_payload (observed 2026-11-12), so the GPU signature and its
	// client nonce cannot be checked. The failure is reported and does
	// not block requests until the response carries GPU evidence again.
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
// and gateway_tee_reportdata_binding — together they prove the E2EE key teep
// encrypts to is the gateway's KMS-issued, hardware-bound key, and E2EE
// authorization reads the gateway factor for ACI/1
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

	// Gateway waivers. hardware_config and boot_config cover RTMR churn on
	// the dev-channel gateway image (the same treatment venice's dstack
	// model tier gets); cpu_id_registry mirrors nearcloud — a Proof of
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
// and the attester pins it, so tls_key_binding is enforced.
var PhalaCloudACIDefaultAllowFail = append(
	slices.DeleteFunc(slices.Clone(ACIDefaultAllowFail), func(f string) bool { return f == FactorTLSKeyBinding }),
	FactorNvidiaSignature,
	FactorNvidiaClientNonce,
	FactorNonceMatch,
	FactorGWNonceMatch,
)

// NanoGPTACIDefaultAllowFail is the default allow_fail list for the gateway
// variant of the ACI/1 response that NanoGPT relays. The variant echoes no
// nonce, so nonce_match and gateway_nonce_match fail and are allowed;
// freshness rests on the enforced gateway_tee_reportdata_binding, and the GPU
// evidence nonce on the enforced nvidia_nonce_client_bound.
var NanoGPTACIDefaultAllowFail = append(slices.Clone(ACIDefaultAllowFail),
	FactorNonceMatch,
	FactorGWNonceMatch,
)

// TrustedRouterDefaultAllowFail is the trustedrouter-specific default
// allow_fail list.
//
// DANGER: this list accepts a provider that proves nothing about the
// downstream model host that runs inference. TrustedRouter attests only its
// own Google Cloud Confidential Space gateway (verified in Tier 4, plus
// live TLS leaf certificate binding in tls_key_binding). Prompts terminate TLS
// inside the Confidential Space gateway and are forwarded over HTTPS to
// downstream model providers without client-to-model E2EE. Every core factor
// describing the downstream inference host fails and is listed here so the
// provider stays usable while every gap stays visible in its report.
// SEE: docs/attestation_gaps/trustedrouter_gateway.md
//
// Every applicable gateway factor (gateway_nonce_match,
// gateway_tee_quote_present, gateway_tee_quote_structure,
// gateway_tee_cert_chain, gateway_tee_quote_signature,
// gateway_tee_debug_disabled, gateway_tee_measurement,
// gateway_tee_hardware_config, gateway_tee_reportdata_binding,
// gateway_tee_tcb_current, gateway_tee_tcb_not_revoked) plus nonce_match and
// tls_key_binding are enforced by default.
var TrustedRouterDefaultAllowFail = []string{
	// No downstream model-host evidence. The gateway is the only attested
	// principal, so every core factor describing the machine running the
	// model fails.
	FactorTEEQuotePresent,
	FactorTEEQuoteStructure,
	FactorTEECertChain,
	FactorTEEQuoteSignature,
	FactorTEEDebugDisabled,
	FactorTEEMeasurement,
	FactorTEEHardwareConfig,
	FactorTEEBootConfig,
	FactorSigningKeyPresent,
	FactorTEEReportData,
	FactorIntelPCSCollateral,
	FactorTEETCBCurrent,
	FactorTEETCBNotRevoked,
	FactorNvidiaPayloadPresent,
	FactorNvidiaSignature,
	FactorNvidiaClaims,
	FactorNvidiaClientNonce,
	FactorNvidiaNRAS,
	FactorE2EECapable,
	FactorE2EEUsable,
	FactorCPUGPUChain,
	FactorMeasuredWeights,
	FactorCPUIDRegistry,
	// Google Confidential Space may introduce new optional JWT claims outside
	// TrustedRouter's release cycle; report unknown claims without blocking.
	FactorResponseSchema,
}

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
	FactorACIKeyCustody, FactorACIBackendNamed, FactorACISessionVerified, FactorACIReceiptVerified,
	FactorTLSKeyBinding, FactorCPUGPUChain, FactorNVSwitchBinding,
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

	// The gateway measurement is compared against Sigstore reference values,
	// and the gateway certificate chain and signature need the AMD KDS, so all
	// three are unavailable offline. FactorSigstoreCode above covers the same
	// fetch for the core tier.
	FactorGWMeasurement,
	FactorGWCertChain,
	FactorGWQuoteSignature,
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
}

// ACIReceiptResult is the result of the cryptographic check of the ACI/1
// receipt of a response: its presence, signature, keyset, session and
// hashes (ACI/1 §9.3).
type ACIReceiptResult struct {
	// Err is set when the receipt is missing, malformed, forged or cites a
	// session that teep did not pin.
	Err error
	// Detail describes a verified receipt.
	Detail string
	// Unknown holds the receipt members that teep does not define.
	Unknown []string
}

// knownSigningAlgos is the allowlist of canonical algorithm names that may
// appear in RawAttestation.SigningAlgo. Values outside this set are reported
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

// ACIKeysetResult holds the result of Venice ACI/1 workload keyset
// verification: the JCS keyset digest recompute, the check that the E2EE
// signing key teep encrypts to is a member of the keyset, and the dstack-KMS
// custody chain from an accepted KMS root to that key. Nil for non-ACI/1
// attestation formats. SEE: aci.VerifyKeyset.
type ACIKeysetResult struct {
	KeysetDigestMatch    bool   // recomputed sha256(JCS(workload_keyset)) == declared workload_keyset_digest
	SigningKeyInKeyset   bool   // top-level signing_public_key is a member of the keyset e2ee_public_keys
	CustodyChainValid    bool   // dstack-KMS signature chain verified to an accepted KMS root for an accepted app id
	GatewayIdentityValid bool   // custody chain valid AND a non-null keyset subject names the accepted app id
	KeysetNotExpired     bool   // the keyset not_after is in the future at verification time
	Err                  error  // non-nil if verification could not complete (malformed input, bad hex, etc.)
	Detail               string // summary of the above
}

// ACISessionResult holds the audit of the attested sessions behind the
// requested model (ACI/1 §9.2). Pinned lists the ids of the sessions that
// passed every check, which each request pins (aci_session_ids, §5.3).
type ACISessionResult struct {
	Pinned  []ACIPinnedSession
	Refused []ACISessionRefusal
	// Err is set when the sessions could not be fetched or selected.
	Err error
	// UnknownFields holds the paths of the members of the session list,
	// the session records and their evidence that teep does not define.
	// response_schema reports them; no check reads them.
	UnknownFields []string
}

// ACIPinnedSession is an attested session that passed the audit, with the
// period of its record (ACI/1 §8.2). A receipt that cites the session must
// have a served_at in this period (§9.3).
type ACIPinnedSession struct {
	ID            string
	EstablishedAt int64
	ExpiresAt     int64
}

// ACISessionRefusal names a session that teep did not pin, and why.
type ACISessionRefusal struct {
	ID         string
	VerifierID string
	Reason     string
}

// TinfoilComponentResult holds per-component Tinfoil Sigstore verification.
type TinfoilComponentResult struct {
	Repo             string
	SigstoreVerified bool
	SigstoreErr      error

	// OIDCIssuer and SAN are the verified Fulcio signer identity from the
	// Sigstore DSSE bundle (SEE: tinfoil.SignerIdentity). Populated only
	// when SigstoreVerified is true; compared against the component's
	// policy entry by tinfoilVerifySignerIdentity.
	OIDCIssuer string
	SAN        string
}

// TinfoilSupplyChainResult holds the results of Tinfoil-specific Sigstore
// supply chain verification and code/hardware measurement comparison.
// Nil for non-Tinfoil providers.
type TinfoilSupplyChainResult struct {
	// Components are the per-repository Sigstore verification results for
	// the Tinfoil GitHub repositories whose release bundles were verified
	// or attempted for this attestation.
	Components []TinfoilComponentResult

	// SigstoreVerified is true when the Sigstore DSSE bundle was fetched
	// and cryptographically verified for the provider's repo.
	SigstoreVerified bool
	SigstoreDetail   string
	SigstoreErr      error

	// CodeMatch is true when code measurements from the Sigstore predicate
	// match the live enclave measurements.
	CodeMatch       bool
	CodeMatchDetail string
	CodeMatchErr    error

	// HWMatch is the matched hardware measurement entry ID (TDX only).
	// Empty when not applicable (SEV-SNP) or when no match found.
	HWMatch    string
	HWMatchErr error

	// GPUHashBound is true when GPU evidence hash was verified in REPORTDATA.
	GPUHashBound bool

	// NVSwitchHashBound is true when NVSwitch evidence hash was verified in
	// REPORTDATA. Only set for multi-GPU Hopper configs with NVLink.
	NVSwitchHashBound bool

	// NVSwitchExpected is true when the GPU topology requires NVSwitch
	// evidence (8-GPU Hopper). When true and NVSwitchHashBound is false,
	// the NVSwitch evidence hash did not match the raw JSON bytes
	// (server-side bug), but the REPORTDATA hash was still verified using
	// the reported hash value.
	NVSwitchExpected bool

	// TDXPolicyErr is the combined error from Tinfoil-specific TDX policy checks.
	// Nil when platform is SEV-SNP or all checks pass.
	TDXPolicyErr    error
	TDXPolicyDetail string
}

// ComposeBindingResult holds the outcome of verifying the app_compose → MRConfigID binding.
type ComposeBindingResult struct {
	// Checked is true when AppCompose was present and verification was attempted.
	Checked bool
	// Err is non-nil when the binding check failed.
	Err error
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
	ImageRepos        []string
	GatewayImageRepos []string
	DigestToRepo      map[string]string // digest hex → normalized image repo, for policy checks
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
	GatewayGCPCS    *GCPCSVerifyResult
	GatewayPoC      *PoCResult
	GatewayNonceHex string // echoed request_nonce from gateway response
	GatewayNonce    Nonce  // nonce we sent to the gateway
	GatewayCompose  *ComposeBindingResult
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

	// E2EEConfigured is true when the provider has E2EE enabled in its
	// configuration. Used by the proxy path where E2EETest is not
	// populated at report-build time but the provider will use E2EE
	// for actual requests. When true and E2EETest is nil, e2ee_usable
	// reports "pending live test" instead of "not configured".
	E2EEConfigured bool

	// Inapplicable maps factor names to reasons they don't apply to this
	// provider's attestation format. Nil uses DefaultInapplicableFactors.
	Inapplicable InapplicableFactors

	// ProviderUsesTLSBinding declares that the provider performs live TLS
	// channel binding. When true, evalTLSKeyBinding fails closed if
	// TLSFingerprint is empty (instead of skipping for E2EE providers).
	ProviderUsesTLSBinding bool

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
	allowFailSet := make(map[string]bool, len(in.AllowFail))
	for _, name := range in.AllowFail {
		allowFailSet[name] = true
	}

	inapplicable := in.Inapplicable
	if inapplicable == nil {
		slog.Warn("BuildReport called without Inapplicable; applying default")
		inapplicable = DefaultInapplicableFactors()
	}

	evaluators := buildEvaluators(in.GatewayTDX != nil || in.GatewaySEV != nil || in.GatewayGCPCS != nil)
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
	if unverified := unverifiedEvidence(in); len(unverified) > 0 {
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
	aciKeysetDigest := ""
	var aciSessionIDs []string
	var aciPinned []ACIPinnedSession
	var aciReceiptKeys []ACIReceiptKey
	var aciNotAfter int64
	if in.Raw != nil {
		tlsKeyFP = in.Raw.TransportTLSFingerprint
		tlsAuthority = in.Raw.TransportTLSAuthority
		format = in.Raw.BackendFormat
		if in.Raw.ModelNameMatch != "" {
			attestedModel, attestedMatch = in.Raw.Model, in.Raw.ModelNameMatch
		}
		if format == FormatACI1 {
			aciNotAfter = in.Raw.ACIKeysetNotAfter
		}
		if in.Raw.ACICanonicalReport {
			aciKeysetDigest = in.Raw.ACIWorkloadKeysetDigest
			aciReceiptKeys = slices.Clone(in.Raw.ACIReceiptKeys)
			if in.ACISessions != nil && in.ACISessions.Err == nil {
				aciPinned = slices.Clone(in.ACISessions.Pinned)
				for _, s := range aciPinned {
					aciSessionIDs = append(aciSessionIDs, s.ID)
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
		ACIKeysetDigest:    aciKeysetDigest,
		ACISessionIDs:      aciSessionIDs,
		ACIPinnedSessions:  aciPinned,
		ACIReceiptKeys:     aciReceiptKeys,
		ACIKeysetNotAfter:  aciNotAfter,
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
func unverifiedEvidence(in *ReportInput) []string {
	if in.Raw == nil {
		return nil
	}
	var missing []string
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
	if in.Raw.GatewayCSJWT != "" && in.GatewayGCPCS == nil {
		missing = append(missing, "gateway_gcp_cs_jwt")
	}
	if in.Raw.BackendFormat == FormatGCPCS && in.GatewayGCPCS == nil {
		missing = append(missing, "gcp_cs_gateway_jwt")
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
		evalACIReceiptVerified,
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
		return evalTDXTCBCurrent(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVTCBCurrent(in)
	default:
		return factor(TierBinding, FactorTEETCBCurrent, Skip, "no parseable TEE quote/report; TCB not extracted")
	}
}

func evalTDXTCBCurrent(in *ReportInput) []FactorResult {
	if in.TDX.TcbStatus == pcs.TcbComponentStatusUpToDate {
		detail := "TCB is UpToDate per Intel PCS"
		if len(in.TDX.AdvisoryIDs) > 0 {
			detail += fmt.Sprintf(" (advisories: %s)", strings.Join(in.TDX.AdvisoryIDs, ", "))
		}
		return factor(TierBinding, FactorTEETCBCurrent, Pass, detail)
	}
	if in.TDX.TcbStatus == pcs.TcbComponentStatusSwHardeningNeeded || in.TDX.TcbStatus == pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded {
		detail := fmt.Sprintf("TCB status: %s — software/config mitigations required for known advisories", in.TDX.TcbStatus)
		if len(in.TDX.AdvisoryIDs) > 0 {
			detail += fmt.Sprintf(" (%s)", strings.Join(in.TDX.AdvisoryIDs, ", "))
		}
		return factor(TierBinding, FactorTEETCBCurrent, Fail, detail)
	}
	if in.TDX.TcbStatus == pcs.TcbComponentStatusOutOfDate || in.TDX.TcbStatus == pcs.TcbComponentStatusRevoked || in.TDX.TcbStatus == pcs.TcbComponentStatusOutOfDateConfigurationNeeded {
		detail := fmt.Sprintf("TCB status: %s — firmware has known vulnerabilities", in.TDX.TcbStatus)
		if len(in.TDX.AdvisoryIDs) > 0 {
			detail += fmt.Sprintf(" (%s)", strings.Join(in.TDX.AdvisoryIDs, ", "))
		}
		return factor(TierBinding, FactorTEETCBCurrent, Fail, detail)
	}
	if in.TDX.CollateralErr != nil {
		svnHex := hex.EncodeToString(in.TDX.TeeTCBSVN)
		return factor(TierBinding, FactorTEETCBCurrent, Skip,
			fmt.Sprintf("TEE_TCB_SVN: %s (Intel PCS collateral fetch failed: %v)", svnHex, in.TDX.CollateralErr))
	}
	svnHex := hex.EncodeToString(in.TDX.TeeTCBSVN)
	return factor(TierBinding, FactorTEETCBCurrent, Skip,
		fmt.Sprintf("TEE_TCB_SVN: %s (offline; full check requires Intel PCS)", svnHex))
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
		return evalTDXTCBNotRevoked(in)
	case in.SEV != nil && in.SEV.ParseErr == nil:
		return evalSEVTCBNotRevoked(in)
	default:
		return factor(TierBinding, FactorTEETCBNotRevoked, Skip, "no parseable TEE quote/report")
	}
}

func evalTDXTCBNotRevoked(in *ReportInput) []FactorResult {
	if in.TDX.TcbStatus == "" {
		if in.TDX.CollateralErr != nil {
			return factor(TierBinding, FactorTEETCBNotRevoked, Skip,
				fmt.Sprintf("Intel PCS collateral fetch failed: %v", in.TDX.CollateralErr))
		}
		return factor(TierBinding, FactorTEETCBNotRevoked, Skip, "offline; Intel PCS collateral not fetched")
	}
	if in.TDX.TcbStatus == pcs.TcbComponentStatusRevoked {
		return factor(TierBinding, FactorTEETCBNotRevoked, Fail,
			"TCB status: Revoked — Intel has determined this firmware is fundamentally compromised")
	}
	return factor(TierBinding, FactorTEETCBNotRevoked, Pass,
		fmt.Sprintf("TCB status %s is not Revoked", in.TDX.TcbStatus))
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

// evalACIKeyCustody evaluates Venice ACI/1's key custody factor. The
// verification chain is: the gateway TDX quote's REPORTDATA binds the
// top-level signing_public_key (SEE: gateway_tee_reportdata_binding); that
// key must be a member of the keyset e2ee_public_keys; the keyset digest
// must recompute; and the dstack-KMS custody chain must connect the same key
// to an accepted KMS root, with the app id read from the quote-bound RTMR3
// event log (SEE: gateway_event_log_integrity). The custody chain is what
// connects the keys to an authority outside the response — the digest and
// membership checks alone prove only self-consistency. NotApplicable for
// every format other than ACI/1. Enforced whenever ACI/1 is in use; never
// added to any allow_fail list because it is verifiable from data already
// present in the attestation response.
func evalACIKeyCustody(in *ReportInput) []FactorResult {
	if in.Raw.BackendFormat != FormatACI1 {
		return factor(TierBinding, FactorACIKeyCustody, NotApplicable,
			"not ACI/1 format")
	}
	if in.ACIKeyset == nil {
		return factor(TierBinding, FactorACIKeyCustody, Fail,
			"ACI/1 keyset verification was not performed")
	}
	if in.ACIKeyset.Err != nil {
		return factor(TierBinding, FactorACIKeyCustody, Fail,
			fmt.Sprintf("keyset verification error: %v", in.ACIKeyset.Err))
	}
	if !in.ACIKeyset.KeysetDigestMatch || !in.ACIKeyset.SigningKeyInKeyset ||
		!in.ACIKeyset.CustodyChainValid || !in.ACIKeyset.GatewayIdentityValid ||
		!in.ACIKeyset.KeysetNotExpired {
		return factor(TierBinding, FactorACIKeyCustody, Fail, in.ACIKeyset.Detail)
	}
	return factor(TierBinding, FactorACIKeyCustody, Pass, in.ACIKeyset.Detail)
}

// evalACISessionVerified states whether at least one attested session of the
// requested model passed every check of the session audit. The gateway
// forwards a pinned request only through a pinned session, so the sessions
// are the verified upstreams of the request. NotApplicable for every format
// other than the canonical ACI/1 report; enforced for it.
func evalACISessionVerified(in *ReportInput) []FactorResult {
	if in.Raw == nil || !in.Raw.ACICanonicalReport {
		return factor(TierBinding, FactorACISessionVerified, NotApplicable,
			"not the canonical ACI/1 report")
	}
	s := in.ACISessions
	switch {
	case s == nil:
		return factor(TierBinding, FactorACISessionVerified, Fail,
			"the attested sessions were not audited")
	case s.Err != nil:
		return factor(TierBinding, FactorACISessionVerified, Fail,
			fmt.Sprintf("attested sessions: %v", s.Err))
	case len(s.Pinned) == 0:
		return factor(TierBinding, FactorACISessionVerified, Fail,
			fmt.Sprintf("no attested session passed the audit (%d refused%s)", len(s.Refused), refusalSummary(s.Refused)))
	}
	return factor(TierBinding, FactorACISessionVerified, Pass,
		fmt.Sprintf("%d attested sessions pinned: genuine TDX and GPU with allowed MRTD/MRSEAM, workload policy not checked (%d refused%s)", len(s.Pinned), len(s.Refused), refusalSummary(s.Refused)))
}

// evalACIReceiptVerified states whether the receipt of the teep verify
// probe passed the cryptographic receipt check. teep serve checks the
// receipt of every response and fails the response otherwise; its report
// has no probe, so the factor is a deferred Skip there, as it is without an
// API key or when the probe failed before the receipt check (e2ee_usable
// reports that failure). NotApplicable for every format other than the
// canonical ACI/1 report; enforced for it.
func evalACIReceiptVerified(in *ReportInput) []FactorResult {
	if in.Raw == nil || !in.Raw.ACICanonicalReport {
		return factor(TierBinding, FactorACIReceiptVerified, NotApplicable, "not the canonical ACI/1 report")
	}
	if in.E2EETest == nil {
		// teep verify runs the probe after BuildReport and then sets the
		// factor with MarkACIReceipt.
		return []FactorResult{aciReceiptFactor(nil, "no probe: teep serve checks the receipt of every response")}
	}
	return []FactorResult{aciReceiptFactor(in.E2EETest, "")}
}

// aciReceiptFactor states the receipt check of probe t. A nil t is a
// deferred Skip with noProbe as its detail.
func aciReceiptFactor(t *E2EETestResult, noProbe string) FactorResult {
	deferred := func(detail string) FactorResult {
		return FactorResult{Tier: TierBinding, Name: FactorACIReceiptVerified, Status: Skip, Detail: detail, Deferred: true}
	}
	switch {
	case t == nil:
		return deferred(noProbe)
	case t.NoAPIKey:
		return deferred("no probe: an API key is required")
	case t.Receipt == nil && t.NoReceiptCheck != "":
		return deferred(t.NoReceiptCheck)
	case t.Receipt == nil:
		return deferred("no receipt check of the probe: the probe stream failed (SEE: e2ee_usable), or a replayed capture holds no receipt result")
	case t.Receipt.Err != nil:
		return FactorResult{Tier: TierBinding, Name: FactorACIReceiptVerified, Status: Fail, Detail: fmt.Sprintf("receipt: %v", t.Receipt.Err)}
	}
	detail := t.Receipt.Detail
	if len(t.Receipt.Unknown) > 0 {
		detail += fmt.Sprintf("; members not checked: %q", t.Receipt.Unknown)
	}
	return FactorResult{Tier: TierBinding, Name: FactorACIReceiptVerified, Status: Pass, Detail: detail}
}

// refusalSummary names the reason of the first refused session.
func refusalSummary(refused []ACISessionRefusal) string {
	if len(refused) == 0 {
		return ""
	}
	return "; first: " + refused[0].Reason
}

// evalACIBackendNamed states whether attested evidence of an ACI/1 response
// binds the backend that serves the requested model. The quote attests the
// gateway, not a backend, and its REPORTDATA binds no model: the gateway
// variant of the response names no model, and the Venice variant's model and
// upstream_model fields are the provider's assertion. No ACI/1 evidence
// binds a backend today, so the factor fails, and its detail names the
// provider-asserted fields when the response has them. Allowed to fail by
// default (ACIDefaultAllowFail), so every ACI/1 report states the gap.
func evalACIBackendNamed(in *ReportInput) []FactorResult {
	if in.Raw.BackendFormat != FormatACI1 {
		return factor(TierBinding, FactorACIBackendNamed, NotApplicable, "not ACI/1 format")
	}
	detail := "the attestation binds no backend for the requested model"
	if in.Raw.Model != "" || in.Raw.UpstreamModel != "" {
		detail += fmt.Sprintf("; the response names model %q / upstream %q, provider-asserted", in.Raw.Model, in.Raw.UpstreamModel)
	}
	return factor(TierBinding, FactorACIBackendNamed, Fail, detail)
}

// validateEd25519Hex checks that s is 64 valid hex characters (32-byte Ed25519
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

// ---------------------------------------------------------------------------
// Tier 3: Supply Chain & Channel Integrity evaluators
// ---------------------------------------------------------------------------

func evalTLSKeyBinding(in *ReportInput) []FactorResult {
	if in.ProviderUsesTLSBinding {
		if in.GatewayGCPCS != nil && in.GatewayGCPCS.ReportDataBindingErr != nil {
			return factor(TierSupplyChain, FactorTLSKeyBinding, Fail,
				fmt.Sprintf("gateway Confidential Space TLS leaf binding failed: %v", in.GatewayGCPCS.ReportDataBindingErr))
		}
		if _, err := tlsct.NewTransportIdentity(in.Raw.TransportTLSAuthority, in.Raw.TransportTLSFingerprint); err != nil {
			return factor(TierSupplyChain, FactorTLSKeyBinding, Fail,
				"provider declares TLS binding but derived transport identity is invalid: "+err.Error())
		}
		return factor(TierSupplyChain, FactorTLSKeyBinding, Pass,
			"TLS transport SPKI bound to attestation")
	}

	switch {
	case in.Raw.TLSFingerprint != "":
		fpPreview := in.Raw.TLSFingerprint
		if len(fpPreview) > 16 {
			fpPreview = fpPreview[:16] + "..."
		}
		return factor(TierSupplyChain, FactorTLSKeyBinding, Pass,
			fmt.Sprintf("TLS certificate SPKI bound to attestation (%s)", fpPreview))
	case in.Raw.SigningKey != "":
		return factor(TierSupplyChain, FactorTLSKeyBinding, Skip,
			"provider uses E2EE key exchange; TLS binding not applicable")
	default:
		return factor(TierSupplyChain, FactorTLSKeyBinding, Fail,
			"no TLS certificate binding in attestation")
	}
}
func evalCPUGPUChain(in *ReportInput) []FactorResult {
	if in.TinfoilSC != nil && in.TinfoilSC.GPUHashBound {
		return factor(TierSupplyChain, FactorCPUGPUChain, Pass,
			"GPU evidence hash verified in REPORTDATA")
	}
	return factor(TierSupplyChain, FactorCPUGPUChain, Fail, "CPU-GPU attestation not bound")
}
func evalNVSwitchBinding(in *ReportInput) []FactorResult {
	if in.TinfoilSC == nil {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Skip,
			"Tinfoil supply chain not verified")
	}
	if !in.TinfoilSC.GPUHashBound {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Skip,
			"no GPU evidence; NVSwitch check not applicable")
	}
	if in.TinfoilSC.NVSwitchHashBound {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Pass,
			"NVSwitch evidence hash verified in REPORTDATA")
	}
	if in.TinfoilSC.NVSwitchExpected {
		// NVSwitch was expected (8-GPU Hopper) but the evidence hash did
		// not match the raw JSON bytes. This is a server-side bug (JSON
		// re-encoding), but the REPORTDATA hash was still verified using
		// the reported hash value. Fail closed for the NVSwitch binding
		// factor since the evidence hash binding is broken.
		return factor(TierSupplyChain, FactorNVSwitchBinding, Fail,
			"NVSwitch evidence hash mismatch (server-side JSON re-encoding bug)")
	}
	// GPUHashBound but no NVSwitch — topology doesn't require it (< 8 GPUs
	// or Blackwell-only). This is a successful verification outcome: the
	// GPU topology was validated and NVSwitch is correctly absent.
	return factor(TierSupplyChain, FactorNVSwitchBinding, Pass,
		"NVSwitch not required for this GPU topology (verified absent)")
}
func evalMeasuredModelWeights(in *ReportInput) []FactorResult {
	// Tinfoil: dm-verity root hash is part of the Sigstore-verified code
	// measurement. If Sigstore + code measurements pass, model weights are
	// transitively authenticated via the dm-verity chain.
	if in.TinfoilSC != nil && in.TinfoilSC.SigstoreVerified && in.TinfoilSC.CodeMatch && hasCoreQuote(in) {
		return factor(TierSupplyChain, FactorMeasuredWeights, Pass,
			"model weights transitively authenticated via Sigstore + dm-verity code measurements")
	}
	return factor(TierSupplyChain, FactorMeasuredWeights, Fail, "no model weight hashes")
}
func evalBuildTransparencyLog(in *ReportInput) []FactorResult {
	if in.TinfoilSC != nil {
		return []FactorResult{tinfoilBuildTransparencyResult(in.TinfoilSC)}
	}

	scPolicy := in.SupplyChainPolicy
	if scPolicy.IsNoSupplyChainSurface() {
		return []FactorResult{{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
			Detail: "provider has no supply chain policy to enforce (reviewed decision)"}}
	}
	if scPolicy == nil && hasComposeSupplyChainData(in) {
		// Supply chain data with no policy fails closed rather than N/A
		// (SEE: NoSupplyChainSurface).
		return []FactorResult{{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
			Detail: "supply chain data is present but no policy is configured"}}
	}

	if len(in.Rekor) == 0 {
		return []FactorResult{buildTransparencyNoRekor(in, scPolicy)}
	}

	return []FactorResult{rekorProvenanceResult(in, scPolicy)}
}

// hasComposeSupplyChainData reports whether raw attestation processing
// extracted docker-compose supply chain evidence (component repos, Rekor
// provenance, or a compose hash), independent of whether a policy is
// configured to validate it. The supply chain dispatchers use it to fail
// closed on data-with-no-policy while keeping no-data NotApplicable.
func hasComposeSupplyChainData(in *ReportInput) bool {
	return len(in.ImageRepos) > 0 ||
		len(in.GatewayImageRepos) > 0 ||
		len(in.Rekor) > 0 ||
		(in.Raw != nil && in.Raw.ComposeHash != "")
}

// tinfoilBuildTransparencyResult reports the build_transparency_log factor for
// a Tinfoil result. The SigstoreVerified and SigstoreErr scalars describe the
// first repo only, so this checks every component as well: a later component
// that failed must not report Pass here (SEE: tinfoilComponentsVerified).
func tinfoilBuildTransparencyResult(sc *TinfoilSupplyChainResult) FactorResult {
	f := FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency}
	if sc.SigstoreErr != nil {
		f.Status = Fail
		f.Detail = fmt.Sprintf("Tinfoil Sigstore supply chain verification failed: %v", sc.SigstoreErr)
		return f
	}
	if !sc.SigstoreVerified {
		f.Status = Fail
		f.Detail = "Tinfoil Sigstore DSSE bundle not verified"
		return f
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		f.Status = Fail
		f.Detail = fmt.Sprintf("Tinfoil component %q failed Sigstore verification: %v", repo, err)
		return f
	}
	if !tinfoilComponentsVerified(sc) {
		f.Status = Fail
		f.Detail = "Tinfoil supply chain components not verified"
		return f
	}
	f.Status = Pass
	if sc.SigstoreDetail != "" {
		f.Detail = sc.SigstoreDetail
	} else {
		f.Detail = "Tinfoil Sigstore DSSE bundle verified"
	}
	return f
}

// checkComponentRepoPolicy validates compose model and gateway component repos
// against the supply chain policy. Returns (result, true) on policy violation.
func checkComponentRepoPolicy(in *ReportInput, scPolicy *SupplyChainPolicy) (FactorResult, bool) {
	fail := FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail}

	if len(in.ImageRepos) == 0 {
		fail.Detail = "no attested model component repositories extracted from compose"
		return fail, true
	}
	for _, repo := range in.ImageRepos {
		if !scPolicy.AllowedInModel(repo) {
			fail.Detail = fmt.Sprintf("model component %q not recognized for provider/tier (%s)",
				repo, strings.Join(scPolicy.ModelRepoNames(), ", "))
			return fail, true
		}
	}
	// Gateway repos are required only when this report carries gateway
	// evidence: a provider can serve gateway and non-gateway formats under
	// one name (venice dstack vs ACI/1), and a policy that lists gateway
	// images must not fail the formats that have no gateway. A gateway
	// quote supplied without verification is blocked by unverifiedEvidence
	// before this factor matters.
	if scPolicy.HasGatewayImages() && (in.GatewayTDX != nil || in.GatewaySEV != nil || in.GatewayGCPCS != nil) {
		if len(in.GatewayImageRepos) == 0 {
			fail.Detail = "no attested gateway component repositories extracted from compose"
			return fail, true
		}
		for _, repo := range in.GatewayImageRepos {
			if !scPolicy.AllowedInGateway(repo) {
				fail.Detail = fmt.Sprintf("gateway component %q not recognized for provider/tier (%s)",
					repo, strings.Join(scPolicy.GatewayRepoNames(), ", "))
				return fail, true
			}
		}
	} else if len(in.GatewayImageRepos) > 0 {
		fail.Detail = fmt.Sprintf("provider %q has no gateway components in policy but %d gateway component repos were extracted",
			in.Provider, len(in.GatewayImageRepos))
		return fail, true
	}
	return FactorResult{}, false
}

// buildTransparencyNoRekor handles the build_transparency_log factor when
// no Rekor provenance is available.
func buildTransparencyNoRekor(in *ReportInput, scPolicy *SupplyChainPolicy) FactorResult {
	if scPolicy != nil {
		if !scPolicy.HasSignedComponents() {
			return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
				Detail: "all configured components are compose-binding-only; no transparency log required"}
		}
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
			Detail: "no Rekor provenance fetched for attested component digests"}
	}
	if in.Raw != nil && in.Raw.ComposeHash != "" {
		hashPreview := in.Raw.ComposeHash
		if len(hashPreview) > 8 {
			hashPreview = hashPreview[:8] + "..."
		}
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Skip,
			Detail: fmt.Sprintf("compose hash present (%s) but no Rekor provenance fetched", hashPreview)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
		Detail: "no build transparency log"}
}

// rekorEntryKind is the classification of a single Rekor provenance entry.
type rekorEntryKind int

const (
	rekorFulcio      rekorEntryKind = iota // Fulcio-signed provenance
	rekorSigstore                          // Sigstore presence only
	rekorComposeOnly                       // Compose-bound component; no Rekor proof expected
	rekorFailed                            // policy violation or unexpected signer
)

// classifyRekorEntry classifies a single Rekor entry against the supply chain
// policy. On rekorFailed, failDetail is the error message. On rekorFulcio,
// commitDetail is populated for the first verified entry.
func classifyRekorEntry(r *RekorProvenance, img *ImageProvenance, imageRepo string, scPolicy *SupplyChainPolicy) (kind rekorEntryKind, failDetail string) {
	if img != nil && img.Provenance == ComposeBindingOnly {
		return rekorComposeOnly, ""
	}
	if r.Err != nil {
		return rekorFailed, fmt.Sprintf("component %q: Rekor provenance fetch failed: %v", imageRepo, r.Err)
	}

	switch {
	case img != nil && img.Provenance == FulcioSigned:
		if detail, failed := verifyFulcioEntry(r, img, imageRepo); failed {
			return rekorFailed, detail
		}
		if !r.HasCert {
			return rekorSigstore, ""
		}
		return rekorFulcio, ""

	case img != nil:
		if img.Provenance == SigstorePresent && img.KeyFingerprint != "" && r.KeyFingerprint != "" {
			if detail, failed := verifyKeyFingerprint(r, img, imageRepo); failed {
				return rekorFailed, detail
			}
		}
		return rekorSigstore, ""

	case scPolicy == nil:
		if !r.HasCert {
			return rekorSigstore, ""
		}
		if r.OIDCIssuer != "https://token.actions.githubusercontent.com" {
			return rekorFailed, "unexpected OIDC issuer: " + r.OIDCIssuer
		}
		return rekorFulcio, ""

	default:
		if !r.HasCert {
			return rekorSigstore, ""
		}
		if r.OIDCIssuer != "https://token.actions.githubusercontent.com" {
			return rekorFailed, "unexpected OIDC issuer: " + r.OIDCIssuer
		}
		return rekorFulcio, ""
	}
}

// rekorProvenanceResult verifies Rekor provenance entries against the supply
// chain policy.
func rekorProvenanceResult(in *ReportInput, scPolicy *SupplyChainPolicy) FactorResult {
	var fulcioVerified int
	var sigstorePresent int
	var setVerified int
	var inclusionVerified int
	var composeOnly int
	var detail string

	for i := range in.Rekor {
		r := &in.Rekor[i]
		imageRepo := in.DigestToRepo[r.Digest]
		var img *ImageProvenance
		if scPolicy != nil {
			img = scPolicy.Lookup(imageRepo)
		}

		kind, failDetail := classifyRekorEntry(r, img, imageRepo, scPolicy)
		switch kind {
		case rekorFailed:
			return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail, Detail: failDetail}
		case rekorComposeOnly:
			composeOnly++
		case rekorFulcio:
			if r.SETErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification failed: %v", imageRepo, r.SETErr)}
			}
			if r.InclusionErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification failed: %v", imageRepo, r.InclusionErr)}
			}
			if r.SETVerified {
				setVerified++
			}
			if r.InclusionVerified {
				inclusionVerified++
			}
			fulcioVerified++
			if detail == "" {
				detail = formatRekorCommitDetail(r)
			}
		case rekorSigstore:
			if r.SETErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification failed for Sigstore entry: %v", imageRepo, r.SETErr)}
			}
			if !r.SETVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification did not succeed for Sigstore entry", imageRepo)}
			}
			if r.InclusionErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification failed for Sigstore entry: %v", imageRepo, r.InclusionErr)}
			}
			if !r.InclusionVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification did not succeed for Sigstore entry", imageRepo)}
			}
			setVerified++
			inclusionVerified++
			sigstorePresent++
		}
	}
	if fulcioVerified+sigstorePresent == 0 && composeOnly > 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
			Detail: fmt.Sprintf("%d compose-binding-only component(s); no transparency log required", composeOnly)}
	}

	return formatBuildTransparencyResult(scPolicy, fulcioVerified, sigstorePresent, setVerified, inclusionVerified, len(in.Rekor), detail)
}

// verifyKeyFingerprint compares a Rekor entry's raw signing key fingerprint
// against the policy's pinned KeyFingerprint in constant time.
func verifyKeyFingerprint(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	if r.KeyFingerprint == "" {
		return fmt.Sprintf("component %q: missing signing key fingerprint", imageRepo), true
	}
	fpGot, errG := hex.DecodeString(r.KeyFingerprint)
	fpWant, errW := hex.DecodeString(img.KeyFingerprint)
	if errG != nil || errW != nil || subtle.ConstantTimeCompare(fpGot, fpWant) != 1 {
		return fmt.Sprintf("component %q: unexpected signing key fingerprint %s (expected %s)",
			imageRepo, truncHex(r.KeyFingerprint), truncHex(img.KeyFingerprint)), true
	}
	return "", false
}

// verifyFulcioIdentity checks a Fulcio certificate's SAN URI against
// OIDCIdentities, OIDCIdentity, or WorkflowPattern.
func verifyFulcioIdentity(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	subject := strings.TrimSpace(r.SubjectURI)
	switch {
	case len(img.OIDCIdentities) > 0:
		if !containsFoldCT(subject, img.OIDCIdentities) {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected one of %v)", imageRepo, r.SubjectURI, img.OIDCIdentities), true
		}
	case img.OIDCIdentity != "":
		if subtle.ConstantTimeCompare(
			[]byte(strings.ToLower(subject)),
			[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIdentity))),
		) != 1 {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected %q)", imageRepo, r.SubjectURI, img.OIDCIdentity), true
		}
	case img.WorkflowPattern != "":
		re, err := regexp.Compile(img.WorkflowPattern)
		if err != nil {
			return fmt.Sprintf("component %q: invalid workflow pattern %q: %v", imageRepo, img.WorkflowPattern, err), true
		}
		if !re.MatchString(subject) {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected pattern %q)", imageRepo, r.SubjectURI, img.WorkflowPattern), true
		}
	}
	return "", false
}

// hasFulcioIdentityPolicy reports whether img constrains the Fulcio SAN URI.
func hasFulcioIdentityPolicy(img *ImageProvenance) bool {
	return img.OIDCIdentity != "" || len(img.OIDCIdentities) > 0 || img.WorkflowPattern != ""
}

// verifyFulcioEntry checks a single Rekor entry against a FulcioSigned policy.
// When an entry has a raw key (no X.509 cert) and the policy also pins a static
// KeyFingerprint, it verifies that static key instead. Returns (detail, true) on failure.
func verifyFulcioEntry(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	if r.SignatureErr != nil && !img.NoDSSE {
		return fmt.Sprintf("component %q: DSSE envelope signature verification failed: %v", imageRepo, r.SignatureErr), true
	}
	if !r.HasCert && r.HasNonFulcioCert {
		return fmt.Sprintf("component %q: expected Fulcio certificate but entry has non-Fulcio X.509 cert (no OIDC issuer OID)", imageRepo), true
	}
	if !r.HasCert {
		if img.KeyFingerprint != "" {
			return verifyKeyFingerprint(r, img, imageRepo)
		}
		return fmt.Sprintf("component %q: expected Fulcio certificate but entry has raw key", imageRepo), true
	}
	if subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(strings.TrimSpace(r.OIDCIssuer))),
		[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIssuer))),
	) != 1 {
		return fmt.Sprintf("component %q: unexpected OIDC issuer %q (expected %q)", imageRepo, r.OIDCIssuer, img.OIDCIssuer), true
	}
	if detail, failed := verifyFulcioIdentity(r, img, imageRepo); failed {
		return detail, true
	}
	repoID := strings.TrimSpace(r.SourceRepo)
	repoURL := strings.TrimSpace(r.SourceRepoURL)
	if !containsFold(repoID, img.SourceRepos) && !containsFold(repoURL, img.SourceRepos) {
		return fmt.Sprintf("component %q: unexpected source repo %q (expected %v)", imageRepo, repoID, img.SourceRepos), true
	}
	return "", false
}

// formatRekorCommitDetail formats a commit summary from a Rekor provenance entry.
func formatRekorCommitDetail(r *RekorProvenance) string {
	commit := r.SourceCommit
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return fmt.Sprintf("%s@%s, %s", r.SourceRepo, commit, r.RunnerEnv)
}

// formatBuildTransparencyResult produces the final factor result for
// build_transparency_log after processing all Rekor entries.
func formatBuildTransparencyResult(scPolicy *SupplyChainPolicy, fulcioVerified, sigstorePresent, setVerified, inclusionVerified, rekorCount int, detail string) FactorResult {
	f := FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency}
	logVerify := ""
	if setVerified > 0 || inclusionVerified > 0 {
		verifiedCount := fulcioVerified + sigstorePresent
		logVerify = fmt.Sprintf("; log integrity: SET %d/%d, inclusion %d/%d",
			setVerified, verifiedCount,
			inclusionVerified, verifiedCount)
	}
	switch {
	case scPolicy != nil && fulcioVerified > 0 && sigstorePresent > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) verified by Fulcio provenance; %d present in Sigstore (%s%s)",
			fulcioVerified, sigstorePresent, detail, logVerify)
	case scPolicy != nil && fulcioVerified > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) verified by Fulcio provenance (%s%s)", fulcioVerified, detail, logVerify)
	case scPolicy != nil && sigstorePresent > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) present in Sigstore (no Fulcio provenance%s)", sigstorePresent, logVerify)
	case fulcioVerified > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d/%d component(s) have Sigstore build provenance (%s%s)", fulcioVerified, rekorCount, detail, logVerify)
	default:
		f.Status = Skip
		f.Detail = "all components signed with raw keys (no Fulcio build provenance)"
	}
	return f
}

func evalComponentRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilComponentRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return factor(TierSupplyChain, FactorComponentRecognition, NotApplicable,
			"provider has no supply chain policy to enforce (reviewed decision)")
	case in.SupplyChainPolicy != nil:
		return []FactorResult{evalComposeComponentRecognition(in)}
	case hasComposeSupplyChainData(in):
		return factor(TierSupplyChain, FactorComponentRecognition, Fail,
			"supply chain data is present but no policy is configured")
	default:
		return factor(TierSupplyChain, FactorComponentRecognition, NotApplicable,
			"provider has no component supply chain policy")
	}
}

func evalComposeComponentRecognition(in *ReportInput) FactorResult {
	if f, done := checkComponentRepoPolicy(in, in.SupplyChainPolicy); done {
		return f
	}
	f := FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Pass}
	f.Detail = fmt.Sprintf("%d model component(s) recognized", len(in.ImageRepos))
	if len(in.GatewayImageRepos) > 0 {
		f.Detail += fmt.Sprintf("; %d gateway component(s) recognized", len(in.GatewayImageRepos))
	}
	return f
}

// evalTinfoilComponentRecognition checks that every Tinfoil supply chain
// component repo has an explicit Images entry in policy.
//
// DANGER: list-only by design — adding the OrgSigner fallback here, or
// enforcing this factor for Tinfoil, turns an unlisted org-signed repo
// from a WARN into a block (SEE: OrgSignerPolicy; guarded by
// TestTinfoilOrgSignerWarnNotBlock).
func evalTinfoilComponentRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
			Detail: "no Tinfoil supply chain component repos recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		if policy.Lookup(repo) == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil component repo %q not recognized by supply chain policy", repo)}
		}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Pass,
		Detail: fmt.Sprintf("%d Tinfoil component repo(s) recognized (%s)",
			len(repos), strings.Join(repos, ", "))}
}

func evalProviderSignerRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilProviderSignerRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return factor(TierSupplyChain, FactorProviderSigner, NotApplicable,
			"provider has no supply chain policy to enforce (reviewed decision)")
	case in.SupplyChainPolicy != nil:
		return []FactorResult{evalComposeProviderSignerRecognition(in)}
	case hasComposeSupplyChainData(in):
		return factor(TierSupplyChain, FactorProviderSigner, Fail,
			"supply chain data is present but no policy is configured")
	default:
		return factor(TierSupplyChain, FactorProviderSigner, NotApplicable,
			"provider has no signer supply chain policy")
	}
}

// evalTinfoilProviderSignerRecognition checks that every Tinfoil component
// resolves to a policy entry (explicit, or built from the OrgSigner rule —
// SEE: tinfoilPolicyImage) marked provider-wide trusted, that its Sigstore
// verification succeeded, and that its attested Fulcio signer identity
// matches the entry. A repo outside both the Images list and the OrgSigner
// rule is an unknown signer and fails.
func evalTinfoilProviderSignerRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "no Tinfoil signer component repos recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		img := tinfoilPolicyImage(policy, repo)
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil repo %q matches neither the supply chain policy nor its provider org signer rule", repo)}
		}
		if !img.ProviderSignerTrusted {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil repo %q is not marked provider-wide trusted in policy", repo)}
		}
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil signer for %q not verified: %v", repo, err)}
	}
	if !tinfoilComponentsVerified(sc) {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "Tinfoil signer not verified"}
	}
	if repo, err := tinfoilSignerIdentityErr(sc, policy); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil signer for %q rejected by policy: %v", repo, err)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Pass,
		Detail: "Tinfoil signer recognized for " + strings.Join(repos, ", ")}
}

func evalComposeProviderSignerRecognition(in *ReportInput) FactorResult {
	scPolicy := in.SupplyChainPolicy
	if !scPolicy.HasSignedComponents() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "no signed components expected by supply chain policy"}
	}
	if len(in.Rekor) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "no Rekor provenance available for provider signer recognition"}
	}
	checked := 0
	for i := range in.Rekor {
		r := &in.Rekor[i]
		repo, failure := componentRepoForDigest(in, r, FactorProviderSigner)
		if failure != nil {
			return *failure
		}
		img := scPolicy.Lookup(repo)
		if img != nil && img.Provenance == ComposeBindingOnly {
			continue
		}
		if img == nil {
			img = scPolicy.LookupBySignature(r)
		}
		checked++
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("component %q has no provider-wide signer policy", repo)}
		}
		if !scPolicy.TrustedProviderSigner(img) {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("component %q signer is not trusted provider-wide", repo)}
		}
		if detail, failed := verifyComponentSignature(r, img, repo, true); failed {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail, Detail: detail}
		}
	}
	if checked == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "no signed components present in attested compose"}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Pass,
		Detail: fmt.Sprintf("%d component signer(s) recognized provider-wide", checked)}
}

func evalComponentSignatureRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilComponentSignatureRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return factor(TierSupplyChain, FactorComponentSignature, NotApplicable,
			"provider has no supply chain policy to enforce (reviewed decision)")
	case in.SupplyChainPolicy != nil:
		return []FactorResult{evalComposeComponentSignatureRecognition(in)}
	case hasComposeSupplyChainData(in):
		return factor(TierSupplyChain, FactorComponentSignature, Fail,
			"supply chain data is present but no policy is configured")
	default:
		return factor(TierSupplyChain, FactorComponentSignature, NotApplicable,
			"provider has no component signature policy")
	}
}

// evalTinfoilComponentSignatureRecognition checks that every Tinfoil
// component resolves to a policy entry (explicit, or built from the
// OrgSigner rule), that its Sigstore verification succeeded, and that its
// attested signer identity matches the entry's OIDC issuer and workflow
// pattern.
func evalTinfoilComponentSignatureRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "no Tinfoil component signature policy target recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		if tinfoilPolicyImage(policy, repo) == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil component %q has no recognized signature policy", repo)}
		}
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil component %q signature not verified: %v", repo, err)}
	}
	if !tinfoilComponentsVerified(sc) {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "Tinfoil component signature not verified"}
	}
	if repo, err := tinfoilSignerIdentityErr(sc, policy); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil component %q signature rejected by policy: %v", repo, err)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Pass,
		Detail: "Tinfoil component signature policy matched for " + strings.Join(repos, ", ")}
}

func evalComposeComponentSignatureRecognition(in *ReportInput) FactorResult {
	scPolicy := in.SupplyChainPolicy
	if !scPolicy.HasSignedComponents() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "no signed components expected by supply chain policy"}
	}
	if len(in.Rekor) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "no Rekor provenance available for component signature recognition"}
	}
	checked := 0
	for i := range in.Rekor {
		r := &in.Rekor[i]
		repo, failure := componentRepoForDigest(in, r, FactorComponentSignature)
		if failure != nil {
			return *failure
		}
		img := scPolicy.Lookup(repo)
		if img != nil && img.Provenance == ComposeBindingOnly {
			continue
		}
		if img == nil {
			img = scPolicy.LookupBySignature(r)
		}
		checked++
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
				Detail: fmt.Sprintf("component %q has no component-specific signature policy", repo)}
		}
		if detail, failed := verifyComponentSignature(r, img, repo, false); failed {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail, Detail: detail}
		}
	}
	if checked == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "no signed components present in attested compose"}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Pass,
		Detail: fmt.Sprintf("%d component signature policy match(es)", checked)}
}

func componentRepoForDigest(in *ReportInput, r *RekorProvenance, factorName string) (string, *FactorResult) {
	repo := strings.TrimSpace(in.DigestToRepo[r.Digest])
	if repo != "" {
		return repo, nil
	}
	return "", &FactorResult{Tier: TierSupplyChain, Name: factorName, Status: Fail,
		Detail: fmt.Sprintf("component digest %q has no associated component repo name", r.Digest)}
}

func verifyComponentSignature(r *RekorProvenance, img *ImageProvenance, repo string, requireProviderSigner bool) (string, bool) {
	if r.Err != nil {
		return fmt.Sprintf("component %q: Rekor provenance fetch failed: %v", repo, r.Err), true
	}
	switch img.Provenance {
	case FulcioSigned:
		return verifyFulcioEntry(r, img, repo)
	case SigstorePresent:
		if img.KeyFingerprint == "" {
			if requireProviderSigner {
				return fmt.Sprintf("component %q: Sigstore-present policy has no provider-wide key or signer identity", repo), true
			}
			return "", false
		}
		return verifyKeyFingerprint(r, img, repo)
	default:
		return "", false
	}
}

// tinfoilSignerIdentityErr checks each component's attested Fulcio signer
// identity against its resolved policy entry, returning the first
// mismatching repo and error, or ("", nil) when every component matches.
// It compares identity only; callers check Sigstore verification first
// (tinfoilComponentsVerified / tinfoilComponentVerificationErr).
func tinfoilSignerIdentityErr(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) (string, error) {
	for _, c := range sc.Components {
		img := tinfoilPolicyImage(policy, c.Repo)
		if img == nil {
			return c.Repo, errors.New("no supply chain policy entry for component")
		}
		if err := tinfoilVerifySignerIdentity(c, img); err != nil {
			return c.Repo, err
		}
	}
	return "", nil
}

// tinfoilVerifySignerIdentity compares a Tinfoil component's attested
// Fulcio signer identity against its policy entry's OIDC issuer and
// workflow pattern. The pattern is independent of the release tag (SEE:
// GitHubReleaseWorkflowPattern): a known component re-signed under a new
// release tag matches; a signer change, different repo, or unexpected
// workflow file does not.
//
// NOTE: the issuer is a public identity, but teeplint bans
// strings.EqualFold in this package, so it is compared with
// subtle.ConstantTimeCompare like verifyFulcioEntry above.
func tinfoilVerifySignerIdentity(c TinfoilComponentResult, img *ImageProvenance) error {
	if img.OIDCIssuer == "" || img.WorkflowPattern == "" {
		return fmt.Errorf("policy entry for %q is missing an OIDC issuer or workflow pattern", img.Repo)
	}
	if c.OIDCIssuer == "" || c.SAN == "" {
		return errors.New("no verified Fulcio signer identity recorded for component")
	}
	if subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(strings.TrimSpace(c.OIDCIssuer))),
		[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIssuer))),
	) != 1 {
		return fmt.Errorf("unexpected OIDC issuer %q (expected %q)", c.OIDCIssuer, img.OIDCIssuer)
	}
	// Defence in depth: both entry points reject an uncompilable pattern
	// via Validate() before evaluation, so reaching this error means a
	// policy built outside those paths. Fail closed rather than panic.
	re, err := regexp.Compile(img.WorkflowPattern)
	if err != nil {
		return fmt.Errorf("policy entry for %q has invalid workflow pattern %q: %w", img.Repo, img.WorkflowPattern, err)
	}
	if !re.MatchString(c.SAN) {
		return fmt.Errorf("signer identity %q does not match expected workflow pattern %q", c.SAN, img.WorkflowPattern)
	}
	return nil
}

func tinfoilComponentRepos(sc *TinfoilSupplyChainResult) []string {
	repos := make([]string, 0, len(sc.Components))
	for _, component := range sc.Components {
		repos = append(repos, component.Repo)
	}
	return repos
}

// tinfoilComponentsVerified reports whether every recorded component passed
// Sigstore verification. An empty Components slice is unverified; the empty
// loop does not make it verified.
func tinfoilComponentsVerified(sc *TinfoilSupplyChainResult) bool {
	if len(sc.Components) == 0 {
		return false
	}
	for _, component := range sc.Components {
		if !component.SigstoreVerified {
			return false
		}
	}
	return true
}

// tinfoilComponentVerificationErr returns the first component verification
// error, if any. An empty Components slice returns a non-nil error so a
// result with no components is unverified.
func tinfoilComponentVerificationErr(sc *TinfoilSupplyChainResult) (string, error) {
	if len(sc.Components) == 0 {
		return "", errors.New("no supply chain components verified")
	}
	for _, component := range sc.Components {
		if component.SigstoreErr != nil {
			return component.Repo, component.SigstoreErr
		}
	}
	return "", nil
}

func evalCPUIDRegistry(in *ReportInput) []FactorResult {
	if in.PoC != nil {
		switch {
		case in.PoC.Registered:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Pass,
				fmt.Sprintf("Proof of Cloud: registered (%s)", in.PoC.Label))
		case in.PoC.Err != nil:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Skip,
				fmt.Sprintf("Proof of Cloud query failed: %v", in.PoC.Err))
		default:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Fail,
				"hardware not found in Proof of Cloud registry; paste intel_quote from --capture at proofofcloud.org to verify")
		}
	}
	if in.TDX != nil && in.TDX.PPID != "" {
		return factor(TierSupplyChain, FactorCPUIDRegistry, Skip,
			fmt.Sprintf("PPID extracted (%s...) but offline; use default mode to check Proof of Cloud",
				in.TDX.PPID[:min(8, len(in.TDX.PPID))]))
	}
	if in.Raw.DeviceID != "" {
		idPreview := in.Raw.DeviceID
		if len(idPreview) > 8 {
			idPreview = idPreview[:8] + "..."
		}
		return factor(TierSupplyChain, FactorCPUIDRegistry, Skip,
			fmt.Sprintf("device ID present (%s) but no registry to verify against", idPreview))
	}
	return factor(TierSupplyChain, FactorCPUIDRegistry, Fail, "no CPU ID registry check")
}
func evalComposeBinding(in *ReportInput) []FactorResult {
	switch {
	case in.Raw != nil && in.Raw.BackendFormat == FormatACI1:
		// ACI/1 publishes no compose manifest for the inference host — a
		// permanent structural absence, not evidence that failed to arrive.
		// Fail rather than Skip so the gap stays visible when the factor is
		// waived (a waived Skip never surfaces in the score). The gateway's
		// own manifest is verified by gateway_compose_binding.
		return factor(TierSupplyChain, FactorComposeBinding, Fail,
			"ACI/1 publishes no compose manifest for the inference host; workload composition is not verifiable")
	case in.Compose == nil || !in.Compose.Checked:
		return factor(TierSupplyChain, FactorComposeBinding, Skip, "no app_compose in attestation response")
	case in.Compose.Err != nil:
		return factor(TierSupplyChain, FactorComposeBinding, Fail, fmt.Sprintf("compose binding failed: %v", in.Compose.Err))
	default:
		return factor(TierSupplyChain, FactorComposeBinding, Pass, "sha256(app_compose) matches MRConfigID")
	}
}
func evalSigstoreVerification(in *ReportInput) []FactorResult {
	if in.Raw != nil && in.Raw.BackendFormat == FormatACI1 && len(in.Sigstore) == 0 {
		// ACI/1 publishes no image digests for the inference host — a
		// permanent structural absence. Fail rather than Skip so the gap
		// stays visible when the factor is waived. When the gateway compose
		// binding verified, its digest-pinned images populate in.Sigstore
		// and evaluate below.
		return factor(TierSupplyChain, FactorSigstoreVerify, Fail,
			"ACI/1 publishes no image digests for the inference host; Sigstore verification is not possible")
	}
	if len(in.Sigstore) == 0 {
		return factor(TierSupplyChain, FactorSigstoreVerify, Skip, "no component digests to verify")
	}

	scPolicy := in.SupplyChainPolicy
	var composeOnly int
	for _, r := range in.Sigstore {
		if r.OK {
			continue
		}
		if scPolicy != nil && len(in.DigestToRepo) > 0 {
			repo := in.DigestToRepo[r.Digest]
			img := scPolicy.Lookup(repo)
			if img != nil && img.Provenance == ComposeBindingOnly {
				composeOnly++
				continue
			}
		}
		var failDetail string
		if r.Err != nil {
			failDetail = r.Err.Error()
		} else {
			failDetail = fmt.Sprintf("HTTP %d", r.Status)
		}
		return factor(TierSupplyChain, FactorSigstoreVerify, Fail,
			fmt.Sprintf("Sigstore check failed for sha256:%s (%s)", r.Digest[:min(16, len(r.Digest))], failDetail))
	}

	inSigstore := len(in.Sigstore) - composeOnly
	if composeOnly > 0 {
		return factor(TierSupplyChain, FactorSigstoreVerify, Pass,
			fmt.Sprintf("%d component digest(s) found in Sigstore transparency log; %d not Sigstore-signed (compose-pinned)", inSigstore, composeOnly))
	}
	return factor(TierSupplyChain, FactorSigstoreVerify, Pass,
		fmt.Sprintf("%d component digest(s) found in Sigstore transparency log", len(in.Sigstore)))
}
func evalSigstoreCodeVerified(in *ReportInput) []FactorResult {
	if in.TinfoilSC == nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Skip,
			"Tinfoil supply chain verification not performed")
	}
	if in.TinfoilSC.SigstoreErr != nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			fmt.Sprintf("Sigstore verification failed: %v", in.TinfoilSC.SigstoreErr))
	}
	if !in.TinfoilSC.SigstoreVerified {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			"Sigstore DSSE bundle not verified")
	}
	if in.TinfoilSC.CodeMatchErr != nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			fmt.Sprintf("code measurement mismatch: %v", in.TinfoilSC.CodeMatchErr))
	}
	if !in.TinfoilSC.CodeMatch {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			"Sigstore verified but code measurements not compared")
	}
	detail := "Sigstore DSSE bundle verified, code measurements match"
	if in.TinfoilSC.SigstoreDetail != "" {
		detail = in.TinfoilSC.SigstoreDetail
	}
	return factor(TierSupplyChain, FactorSigstoreCode, Pass, detail)
}

func evalEventLogIntegrity(in *ReportInput) []FactorResult {
	if len(in.Raw.EventLog) == 0 {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Skip, "no event log entries in attestation response")
	}
	if in.TDX == nil || in.TDX.ParseErr != nil {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Skip, "no parseable TDX quote; cannot compare RTMRs")
	}

	replayed, err := ReplayEventLog(in.Raw.EventLog)
	if err != nil {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Fail, fmt.Sprintf("event log replay failed: %v", err))
	}

	for i := range 4 {
		if replayed[i] != in.TDX.RTMRs[i] {
			return factor(TierSupplyChain, FactorEventLogIntegrity, Fail,
				fmt.Sprintf("RTMR[%d] mismatch: replayed %s, quote %s",
					i, hex.EncodeToString(replayed[i][:])[:16]+"...",
					hex.EncodeToString(in.TDX.RTMRs[i][:])[:16]+"..."))
		}
	}

	return factor(TierSupplyChain, FactorEventLogIntegrity, Pass,
		fmt.Sprintf("event log replayed (%d entries), all 4 RTMRs match quote", len(in.Raw.EventLog)))
}

// ---------------------------------------------------------------------------
// Tier 4: Gateway Attestation evaluators — TDX gateways (nearcloud), and the
// platform dispatch that routes a SEV-SNP gateway to the evaluators below
// ---------------------------------------------------------------------------

func evalGatewayNonceMatch(in *ReportInput) []FactorResult {
	switch {
	case in.GatewayNonceHex == "" && (in.Raw.ACIGatewayVariant || in.Raw.ACICanonicalReport):
		return factor(TierGateway, FactorGWNonceMatch, Fail, aciNoEchoDetail)
	case in.GatewayNonceHex == "":
		return factor(TierGateway, FactorGWNonceMatch, Fail, "gateway request_nonce absent")
	case subtle.ConstantTimeCompare([]byte(in.GatewayNonceHex), []byte(in.GatewayNonce.Hex())) == 1:
		return factor(TierGateway, FactorGWNonceMatch, Pass, fmt.Sprintf("gateway nonce matches (%d hex chars)", len(in.GatewayNonceHex)))
	default:
		return factor(TierGateway, FactorGWNonceMatch, Fail, fmt.Sprintf("gateway nonce mismatch: got %q, want %q", truncHex(in.GatewayNonceHex), truncHex(in.GatewayNonce.Hex())))
	}
}
func evalGatewayQuotePresent(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWQuotePresent, Pass,
			fmt.Sprintf("gateway SEV-SNP report present (%d bytes)", len(in.Raw.GatewaySEVReportBytes)))
	}
	if in.GatewayGCPCS != nil {
		if in.Raw == nil || in.Raw.GatewayCSJWT == "" {
			return factor(TierGateway, FactorGWQuotePresent, Fail, "gateway Confidential Space JWT not available")
		}
		return factor(TierGateway, FactorGWQuotePresent, Pass,
			fmt.Sprintf("gateway Confidential Space JWT present (%d bytes)", len(in.Raw.GatewayCSJWT)))
	}
	if in.GatewayTDX == nil {
		return factor(TierGateway, FactorGWQuotePresent, Fail, "gateway TDX quote not available")
	}
	return factor(TierGateway, FactorGWQuotePresent, Pass,
		fmt.Sprintf("gateway TDX quote present (%d hex chars)", len(in.Raw.GatewayIntelQuote)))
}

// Precondition: one of GatewayTDX, GatewaySEV, or GatewayGCPCS is non-nil (guaranteed by buildEvaluators).
func evalGatewayParseDependent(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVParseDependent(in)
	}
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSParseDependent(in)
	}
	if in.GatewayTDX.ParseErr != nil {
		return []FactorResult{
			{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail, Detail: fmt.Sprintf("gateway TDX quote parse failed: %v", in.GatewayTDX.ParseErr)},
			{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip, Detail: "gateway quote parse failed; cert chain not extracted"},
			{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip, Detail: "gateway quote parse failed; signature not verified"},
			{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Skip, Detail: "gateway quote parse failed; debug flag not checked"},
		}
	}

	results := make([]FactorResult, 0, 4)
	results = append(results, gatewayTDXQuoteStructure(in))

	// gateway_tee_cert_chain
	if in.GatewayTDX.CertChainErr != nil {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail, Detail: fmt.Sprintf("gateway cert chain verification failed: %v", in.GatewayTDX.CertChainErr)})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass, Detail: "gateway certificate chain valid (Intel root CA)"})
	}

	// gateway_tee_quote_signature
	if in.GatewayTDX.SignatureErr != nil {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail, Detail: fmt.Sprintf("gateway quote signature invalid: %v", in.GatewayTDX.SignatureErr)})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Pass, Detail: "gateway quote signature verified"})
	}

	// gateway_tee_debug_disabled
	if in.GatewayTDX.DebugEnabled {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Fail, Detail: "gateway TD_ATTRIBUTES debug bit is set — debug enclave"})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Pass, Detail: "gateway debug bit is 0 (production enclave)"})
	}

	return results
}

// gatewayTDXQuoteStructure evaluates the gateway_tee_quote_structure factor —
// structural validity only. Measurement policy checks are handled by the
// dedicated gateway_tee_measurement, gateway_tee_hardware_config, and
// gateway_tee_boot_config factors.
// Precondition: in.GatewayTDX.ParseErr == nil.
func gatewayTDXQuoteStructure(in *ReportInput) FactorResult {
	mrtdHex := hex.EncodeToString(in.GatewayTDX.MRTD)

	detail := fmt.Sprintf("valid %s structure", tdxQuoteVersion(in.GatewayTDX))
	if len(mrtdHex) >= 16 {
		detail = fmt.Sprintf("valid %s, MRTD: %s...", tdxQuoteVersion(in.GatewayTDX), mrtdHex[:16])
	}
	return FactorResult{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Pass, Detail: detail}
}

// evalGatewayMeasurement checks gateway MRSEAM and MRTD against the
// gateway measurement policy allowlists. Skips when no policy is configured.
func evalGatewayMeasurement(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVMeasurement(in)
	}
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSMeasurement(in)
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Skip, "no parseable gateway TDX quote; cannot check MRSEAM/MRTD")
	}
	gp := in.GatewayPolicy
	if !gp.HasMRTDPolicy() && !gp.HasMRSeamPolicy() {
		return factor(TierGateway, FactorGWMeasurement, Skip, "no gateway MRSEAM/MRTD measurement policy configured")
	}

	mrtdHex := hex.EncodeToString(in.GatewayTDX.MRTD)
	mrSeamHex := hex.EncodeToString(in.GatewayTDX.MRSeam)

	if gp.HasMRTDPolicy() && !containsAllowlist(gp.MRTDAllow, mrtdHex) {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway MRTD not in policy allowlist: %s...", prefixHex(mrtdHex)))
	}
	if gp.HasMRSeamPolicy() && !containsAllowlist(gp.MRSeamAllow, mrSeamHex) {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway MRSEAM not in policy allowlist: %s...", prefixHex(mrSeamHex)))
	}

	var matched string
	switch {
	case gp.HasMRTDPolicy() && gp.HasMRSeamPolicy():
		matched = "gateway MRTD/MRSEAM"
	case gp.HasMRTDPolicy():
		matched = "gateway MRTD"
	default:
		matched = "gateway MRSEAM"
	}
	return factor(TierGateway, FactorGWMeasurement, Pass, matched+" policy matched")
}

// evalGatewayHardwareConfig checks gateway RTMR0 against the gateway
// measurement policy allowlists. Skips when no RTMR0 policy is configured.
func evalGatewayHardwareConfig(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVHardwareConfig(in)
	}
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSHardwareConfig(in)
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Skip, "no parseable gateway TDX quote; cannot check RTMR0")
	}
	gp := in.GatewayPolicy
	if !gp.HasRTMRPolicy(0) {
		return factor(TierGateway, FactorGWHardwareConfig, Skip, "no gateway RTMR0 measurement policy configured")
	}
	rtmrHex := hex.EncodeToString(in.GatewayTDX.RTMRs[0][:])
	if _, ok := gp.RTMRAllow[0][rtmrHex]; !ok {
		return factor(TierGateway, FactorGWHardwareConfig, Fail,
			fmt.Sprintf("gateway RTMR[0] not in policy allowlist: %s...", prefixHex(rtmrHex)))
	}
	return factor(TierGateway, FactorGWHardwareConfig, Pass, "gateway RTMR0 policy matched")
}

// evalGatewayBootConfig checks gateway RTMR1 and RTMR2 against the
// gateway measurement policy allowlists. Skips when neither is configured.
func evalGatewayBootConfig(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		if in.GatewayGCPCS.ParseErr != nil {
			return factor(TierGateway, FactorGWBootConfig, Fail,
				"no parseable gateway Confidential Space JWT; boot config not checked")
		}
		return factor(TierGateway, FactorGWBootConfig, NotApplicable,
			"Google Confidential Space verifies Secure Boot and OS boot internally; no raw RTMR1/RTMR2 registers are exposed")
	}
	if in.GatewaySEV != nil {
		// The launch measurement covers boot config only once the report
		// parses. Passing ahead of that check asserts coverage by a field that
		// was never read.
		if in.GatewaySEV.ParseErr != nil {
			return factor(TierGateway, FactorGWBootConfig, Fail,
				"no parseable gateway report; boot config not checked")
		}
		// Nothing is compared here: gateway_tee_measurement carries the
		// result for the launch measurement.
		return factor(TierGateway, FactorGWBootConfig, NotApplicable,
			"SEV-SNP has no separate boot measurement; the launch measurement (gateway_tee_measurement) covers it")
	}
	if in.GatewayTDX == nil || in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWBootConfig, Skip, "no parseable gateway TDX quote; cannot check RTMR1/RTMR2")
	}
	gp := in.GatewayPolicy
	if !gp.HasRTMRPolicy(1) && !gp.HasRTMRPolicy(2) {
		return factor(TierGateway, FactorGWBootConfig, Skip, "no gateway RTMR1/RTMR2 measurement policy configured")
	}
	for _, i := range []int{1, 2} {
		if !gp.HasRTMRPolicy(i) {
			continue
		}
		rtmrHex := hex.EncodeToString(in.GatewayTDX.RTMRs[i][:])
		if _, ok := gp.RTMRAllow[i][rtmrHex]; !ok {
			return factor(TierGateway, FactorGWBootConfig, Fail,
				fmt.Sprintf("gateway RTMR[%d] not in gateway policy allowlist: %s...", i, prefixHex(rtmrHex)))
		}
	}
	return factor(TierGateway, FactorGWBootConfig, Pass, "gateway RTMR1/RTMR2 policy matched")
}
func evalGatewayReportDataBinding(in *ReportInput) []FactorResult {
	if in.GatewaySEV != nil {
		return evalGatewaySEVReportDataBinding(in)
	}
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSReportDataBinding(in)
	}
	switch {
	case in.GatewayTDX.ParseErr != nil:
		return factor(TierGateway, FactorGWReportData, Fail,
			"gateway TDX quote parse failed; REPORTDATA binding cannot be verified")
	case in.GatewayTDX.ReportDataBindingErr != nil:
		return factor(TierGateway, FactorGWReportData, Fail,
			fmt.Sprintf("gateway REPORTDATA binding failed: %v", in.GatewayTDX.ReportDataBindingErr))
	case in.GatewayTDX.ReportDataBindingDetail != "":
		return factor(TierGateway, FactorGWReportData, Pass,
			in.GatewayTDX.ReportDataBindingDetail)
	default:
		return factor(TierGateway, FactorGWReportData, Fail,
			"no gateway REPORTDATA verifier ran")
	}
}
func evalGatewayComposeBinding(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		return factor(TierGateway, FactorGWComposeBinding, NotApplicable,
			"Google Confidential Space measures a single OCI container digest (gateway_tee_measurement), not a dstack app_compose manifest")
	}
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWComposeBinding, NotApplicable,
			"compose binding is a dstack TDX concept; the gateway is SEV-SNP")
	}
	switch {
	case in.GatewayCompose == nil || !in.GatewayCompose.Checked:
		return factor(TierGateway, FactorGWComposeBinding, Skip, "no gateway app_compose in attestation response")
	case in.GatewayCompose.Err != nil:
		return factor(TierGateway, FactorGWComposeBinding, Fail, fmt.Sprintf("gateway compose binding failed: %v", in.GatewayCompose.Err))
	default:
		return factor(TierGateway, FactorGWComposeBinding, Pass, "gateway sha256(app_compose) matches MRConfigID")
	}
}
func evalGatewayCPUIDRegistry(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		return factor(TierGateway, FactorGWCPUIDRegistry, NotApplicable,
			"Proof of Cloud requires a raw Intel TDX quote; Google Confidential Space exposes an OIDC JWT")
	}
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWCPUIDRegistry, NotApplicable,
			"Proof of Cloud queries an Intel TDX quote; the gateway is SEV-SNP")
	}
	if in.GatewayPoC != nil {
		switch {
		case in.GatewayPoC.Registered:
			return factor(TierGateway, FactorGWCPUIDRegistry, Pass,
				fmt.Sprintf("gateway Proof of Cloud: registered (%s)", in.GatewayPoC.Label))
		case in.GatewayPoC.Err != nil:
			return factor(TierGateway, FactorGWCPUIDRegistry, Skip,
				fmt.Sprintf("gateway Proof of Cloud query failed: %v", in.GatewayPoC.Err))
		default:
			return factor(TierGateway, FactorGWCPUIDRegistry, Fail,
				"gateway hardware not found in Proof of Cloud registry; paste gateway intel_quote from --capture at proofofcloud.org to verify")
		}
	}
	if in.GatewayTDX != nil && in.GatewayTDX.PPID != "" {
		return factor(TierGateway, FactorGWCPUIDRegistry, Skip,
			fmt.Sprintf("gateway PPID extracted (%s...) but offline; use default mode to check Proof of Cloud",
				in.GatewayTDX.PPID[:min(8, len(in.GatewayTDX.PPID))]))
	}
	return factor(TierGateway, FactorGWCPUIDRegistry, Skip,
		"gateway CPU ID registry check not available")
}
func evalGatewayEventLogIntegrity(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, NotApplicable,
			"Google Confidential Space exposes no TDX event log")
	}
	if in.GatewaySEV != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, NotApplicable,
			"SEV-SNP exposes no TDX event log")
	}
	if len(in.GatewayEventLog) == 0 {
		return factor(TierGateway, FactorGWEventLogIntegrity, Skip, "no gateway event log entries in attestation response")
	}
	if in.GatewayTDX.ParseErr != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, Skip, "gateway TDX quote not parseable; cannot compare RTMRs")
	}

	replayed, err := ReplayEventLog(in.GatewayEventLog)
	if err != nil {
		return factor(TierGateway, FactorGWEventLogIntegrity, Fail, fmt.Sprintf("gateway event log replay failed: %v", err))
	}

	for i := range 4 {
		if replayed[i] != in.GatewayTDX.RTMRs[i] {
			return factor(TierGateway, FactorGWEventLogIntegrity, Fail,
				fmt.Sprintf("gateway RTMR[%d] mismatch: replayed %s, quote %s",
					i, hex.EncodeToString(replayed[i][:])[:16]+"...",
					hex.EncodeToString(in.GatewayTDX.RTMRs[i][:])[:16]+"..."))
		}
	}

	return factor(TierGateway, FactorGWEventLogIntegrity, Pass,
		fmt.Sprintf("gateway event log replayed (%d entries), all 4 RTMRs match quote", len(in.GatewayEventLog)))
}

// ---------------------------------------------------------------------------
// Supply chain policy types and helpers (unchanged)
// ---------------------------------------------------------------------------

// ProvenanceType describes the expected level of Sigstore/Rekor evidence for
// a supply-chain component.
type ProvenanceType int

const (
	// FulcioSigned means the component must have a Fulcio-issued certificate in
	// Rekor with a matching OIDC issuer and source repository.
	FulcioSigned ProvenanceType = iota
	// SigstorePresent means the component has an entry in the Sigstore
	// transparency log but specific signer identity is not checked (raw-key
	// signatures or third-party Fulcio certs such as alpine or datadog/agent).
	SigstorePresent
	// ComposeBindingOnly means the component is not expected to be in Sigstore.
	// Security relies on the pinned digest in the attested compose manifest.
	ComposeBindingOnly
)

func (p ProvenanceType) String() string {
	switch p {
	case FulcioSigned:
		return "fulcio-signed"
	case SigstorePresent:
		return "sigstore-present"
	case ComposeBindingOnly:
		return "compose-binding-only"
	default:
		return "unknown"
	}
}

// ImageProvenance declares the expected supply chain evidence for a single
// container image repository.
type ImageProvenance struct {
	Repo           string         // normalised image repo (e.g. "datadog/agent")
	ModelTier      bool           // allowed in model compose
	GatewayTier    bool           // allowed in gateway compose
	Provenance     ProvenanceType // expected evidence level
	KeyFingerprint string         // SHA-256 hex of PKIX public key; checked for SigstorePresent and raw-key FulcioSigned entries
	OIDCIssuer     string         // required when Provenance == FulcioSigned
	OIDCIdentity   string         // SAN URI (workflow identity); checked for FulcioSigned
	OIDCIdentities []string       // optional allowlist of SAN URIs; if set, any matching identity is accepted
	SourceRepos    []string       // required when Provenance == FulcioSigned (repo ID and/or URL)
	NoDSSE         bool           // true = ignore DSSE signature errors; the Rekor record lacks the full envelope that verifyDSSESignature needs
	// ProviderSignerTrusted marks this image's signer as trusted provider-wide.
	// FulcioSigned entries with source repo policy and SigstorePresent entries
	// with a key fingerprint are trusted provider-wide by default.
	ProviderSignerTrusted bool
	// WorkflowPattern is the Fulcio SAN identity regex expected for this
	// component (SEE: GitHubReleaseWorkflowPattern). Checked by
	// tinfoilVerifySignerIdentity and by verifyFulcioEntry when OIDCIdentity
	// and OIDCIdentities are empty.
	WorkflowPattern string
}

// GitHubReleaseWorkflowPattern returns the Fulcio SAN identity regex for a
// GitHub Actions release of repo: any workflow file under .github/workflows,
// signed for any git tag. The regex is independent of the release tag.
// SYNC: tinfoil.WorkflowPattern delegates here, and
// tinfoil.SigstoreVerifier.FetchAndVerify enforces the same pattern as its
// Sigstore certificate-identity check at bundle-verification time.
func GitHubReleaseWorkflowPattern(repo string) string {
	return fmt.Sprintf(`^https://github.com/%s/\.github/workflows/[^@]+@refs/tags/[^/]+$`, regexp.QuoteMeta(repo))
}

// OrgSignerPolicy grants provider-signer trust to attested component repos
// that have no per-repo Images entry: a repo that matches RepoPattern, and
// whose verified Fulcio identity contains OIDCIssuer and that repo's own
// release workflow SAN (GitHubReleaseWorkflowPattern), is signed by the
// provider's established identity.
//
// This rule enforces the GH #118 semantics for components that change: a
// component the provider adds passes the enforced signer factors without a
// teep release, and only fails component_recognition (allow-fail for
// providers that use this rule, thus a persistent WARN). A signer outside the
// rule stays an enforced failure. SEE: TestTinfoilOrgSignerWarnNotBlock
// for the guarded invariants.
type OrgSignerPolicy struct {
	// OIDCIssuer is the Fulcio OIDC issuer required of org-signed repos.
	OIDCIssuer string
	// RepoPattern is the regex an attested repo must match for org-level
	// signer trust, e.g. `^tinfoilsh/[A-Za-z0-9._-]+$`.
	// SupplyChainPolicy.Validate rejects a pattern that does not compile.
	RepoPattern string
}

// SupplyChainPolicyMode selects how a SupplyChainPolicy's absence of
// enforceable images should be interpreted.
type SupplyChainPolicyMode int

const (
	// ComposeSupplyChain is the default (zero-value) mode: Images defines the
	// recognized docker-compose component repos, provider-signer trust, and
	// per-component signature policy for a provider whose attestation
	// includes compose data.
	ComposeSupplyChain SupplyChainPolicyMode = iota
	// NoSupplyChainSurface marks a provider reviewed as having no
	// compose/component supply chain policy to enforce: no compose surface
	// at all, a supply chain verified via a separate path, or a real policy
	// deferred as a tracked gap. Construct via NoSupplyChainPolicy(), never
	// a nil policy: Validate rejects nil at startup and evaluation fails
	// closed, because a nil policy once bypassed compose validation without
	// an error (GH #118, commit 766cb3f).
	NoSupplyChainSurface
)

// SupplyChainPolicy defines the allowed container image repos for a provider.
type SupplyChainPolicy struct {
	Images []ImageProvenance
	// Mode selects how this policy is interpreted. The zero value,
	// ComposeSupplyChain, means Images governs compose validation. Use
	// NoSupplyChainPolicy() to construct the explicit NoSupplyChainSurface
	// sentinel.
	Mode SupplyChainPolicyMode
	// OrgSigner, when non-nil, grants provider-signer trust to attested
	// repos with no Images entry (SEE: OrgSignerPolicy). Nil keeps unknown
	// repos an enforced failure.
	OrgSigner *OrgSignerPolicy
}

// NoSupplyChainPolicy returns the sentinel policy for a provider with no
// compose/component supply chain surface (SEE: NoSupplyChainSurface).
func NoSupplyChainPolicy() *SupplyChainPolicy {
	return &SupplyChainPolicy{Mode: NoSupplyChainSurface}
}

// IsNoSupplyChainSurface reports whether p is the NoSupplyChainPolicy
// sentinel. Nil-safe: a nil receiver returns false.
func (p *SupplyChainPolicy) IsNoSupplyChainSurface() bool {
	return p != nil && p.Mode == NoSupplyChainSurface
}

// Validate rejects a nil policy, a non-sentinel policy with no images, and
// a pattern that does not compile. Run at provider config/startup so a
// malformed policy fails before any request is served.
func (p *SupplyChainPolicy) Validate() error {
	if p == nil {
		return errors.New("supply chain policy is nil; use NoSupplyChainPolicy() for a provider with no supply chain surface")
	}
	if p.Mode == NoSupplyChainSurface {
		return nil
	}
	if len(p.Images) == 0 {
		return errors.New("supply chain policy has no images configured")
	}
	for i := range p.Images {
		if p.Images[i].WorkflowPattern != "" {
			if _, err := regexp.Compile(p.Images[i].WorkflowPattern); err != nil {
				return fmt.Errorf("image[%d] %q: invalid workflow pattern: %w", i, p.Images[i].Repo, err)
			}
		}
	}
	if p.OrgSigner != nil {
		if p.OrgSigner.OIDCIssuer == "" {
			return errors.New("org signer policy has no OIDC issuer")
		}
		if p.OrgSigner.RepoPattern == "" {
			return errors.New("org signer policy has no repo pattern")
		}
		if _, err := regexp.Compile(p.OrgSigner.RepoPattern); err != nil {
			return fmt.Errorf("org signer policy: invalid repo pattern: %w", err)
		}
	}
	return nil
}

// tinfoilPolicyImage resolves the signer policy entry for a Tinfoil
// component repo: the explicit Images entry when listed, else an entry
// built from the OrgSigner rule, else nil.
func tinfoilPolicyImage(policy *SupplyChainPolicy, repo string) *ImageProvenance {
	if img := policy.Lookup(repo); img != nil {
		return img
	}
	return policy.orgImageFor(repo)
}

// TrustedProviderSigner reports whether img has a signer policy strong enough
// to be treated as provider-wide trust.
func (p *SupplyChainPolicy) TrustedProviderSigner(img *ImageProvenance) bool {
	if img == nil {
		return false
	}
	if img.ProviderSignerTrusted {
		return true
	}
	switch img.Provenance {
	case FulcioSigned:
		return img.OIDCIssuer != "" && hasFulcioIdentityPolicy(img) && len(img.SourceRepos) > 0
	case SigstorePresent:
		return img.KeyFingerprint != ""
	default:
		return false
	}
}

// HasSignedComponents reports whether any component in the policy expects
// transparency-log signature evidence.
func (p *SupplyChainPolicy) HasSignedComponents() bool {
	for i := range p.Images {
		if p.Images[i].Provenance != ComposeBindingOnly {
			return true
		}
	}
	return false
}

// Lookup returns the ImageProvenance entry for repo, or nil. Nil-safe: a
// nil receiver (a configuration error — Validate rejects nil at startup)
// returns nil, which fails closed downstream as a factor Fail.
func (p *SupplyChainPolicy) Lookup(repo string) *ImageProvenance {
	if p == nil {
		return nil
	}
	v := strings.ToLower(strings.TrimSpace(repo))
	for i := range p.Images {
		if strings.ToLower(strings.TrimSpace(p.Images[i].Repo)) == v {
			return &p.Images[i]
		}
	}
	return nil
}

// LookupBySignature returns the first policy entry whose component-specific
// signature policy matches r. It is used for repo renames where the component
// name is not yet recognized but the signer/source policy is known.
func (p *SupplyChainPolicy) LookupBySignature(r *RekorProvenance) *ImageProvenance {
	for i := range p.Images {
		img := &p.Images[i]
		if img.Provenance == ComposeBindingOnly {
			continue
		}
		if img.Provenance == SigstorePresent && img.KeyFingerprint == "" {
			continue
		}
		if _, failed := verifyComponentSignature(r, img, img.Repo, false); !failed {
			return img
		}
	}
	return nil
}

// AllowedInModel reports whether repo has a policy entry permitting model tier.
func (p *SupplyChainPolicy) AllowedInModel(repo string) bool {
	img := p.Lookup(repo)
	return img != nil && img.ModelTier
}

// AllowedInGateway reports whether repo has a policy entry permitting gateway tier.
func (p *SupplyChainPolicy) AllowedInGateway(repo string) bool {
	img := p.Lookup(repo)
	return img != nil && img.GatewayTier
}

// HasGatewayImages reports whether any image in the policy allows gateway tier.
func (p *SupplyChainPolicy) HasGatewayImages() bool {
	for i := range p.Images {
		if p.Images[i].GatewayTier {
			return true
		}
	}
	return false
}

// ModelRepoNames returns model-tier image repository names.
func (p *SupplyChainPolicy) ModelRepoNames() []string {
	var out []string
	for i := range p.Images {
		if p.Images[i].ModelTier {
			out = append(out, p.Images[i].Repo)
		}
	}
	return out
}

// GatewayRepoNames returns gateway-tier image repository names.
func (p *SupplyChainPolicy) GatewayRepoNames() []string {
	var out []string
	for i := range p.Images {
		if p.Images[i].GatewayTier {
			out = append(out, p.Images[i].Repo)
		}
	}
	return out
}

// orgImageFor builds the ImageProvenance entry for repo from the OrgSigner
// rule: the org's OIDC issuer plus the repo's own release workflow SAN
// pattern, so the SAN-to-repo binding checked for listed components holds
// for org-trusted ones too. Returns nil when there is no OrgSigner, repo
// does not match RepoPattern, or the pattern does not compile (fails
// closed; Validate rejects bad patterns at startup).
func (p *SupplyChainPolicy) orgImageFor(repo string) *ImageProvenance {
	if p == nil || p.OrgSigner == nil {
		return nil
	}
	// An empty pattern compiles and matches every string. Reject it here as
	// well as in Validate, so a zero-value OrgSignerPolicy trusts no repo.
	if p.OrgSigner.RepoPattern == "" {
		return nil
	}
	re, err := regexp.Compile(p.OrgSigner.RepoPattern)
	if err != nil || !re.MatchString(strings.TrimSpace(repo)) {
		return nil
	}
	return &ImageProvenance{
		Repo:                  repo,
		Provenance:            FulcioSigned,
		OIDCIssuer:            p.OrgSigner.OIDCIssuer,
		WorkflowPattern:       GitHubReleaseWorkflowPattern(repo),
		ProviderSignerTrusted: true,
	}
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

	// Include gateway Confidential Space metadata when present (trustedrouter).
	addGatewayGCPCSMetadata(m, in.GatewayGCPCS)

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

func addGatewayGCPCSMetadata(m map[string]string, cs *GCPCSVerifyResult) {
	if cs == nil || cs.ParseErr != nil {
		return
	}
	if cs.HWModel != "" {
		m["gateway_hardware"] = cs.HWModel
	}
	if cs.ImageDigest != "" {
		m["gateway_image_digest"] = cs.ImageDigest
	}
	if cs.ImageReference != "" {
		m["gateway_image_ref"] = cs.ImageReference
	}
	if cs.InstanceName != "" {
		m["gateway_instance"] = cs.InstanceName
	}
	if cs.Zone != "" {
		m["gateway_zone"] = cs.Zone
	}
}

// evalGatewayTCBCurrent and evalGatewayTCBNotRevoked check the gateway's
// firmware and microcode patch levels.
//
// DANGER: without these, moving a report from the core fields to the gateway
// fields drops TCB enforcement entirely — SEVVerifyResult.TCBErr would be
// computed and never read, and a gateway running below the minimum patch level
// would produce an all-pass tier. The gateway holds request plaintext.
func evalGatewayTCBCurrent(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSTCBCurrent(in.GatewayGCPCS)
	}
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		if in.GatewayTDX != nil {
			return factor(TierGateway, FactorGWTCBCurrent, NotApplicable,
				"TCB minimums for a TDX gateway are checked by the Intel PCS collateral")
		}
		return factor(TierGateway, FactorGWTCBCurrent, Fail, "no parseable gateway report; TCB not extracted")
	}
	if in.GatewaySEV.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBCurrent, Fail,
			fmt.Sprintf("gateway SEV-SNP TCB below minimum: %v", in.GatewaySEV.TCBErr))
	}
	tcb := in.GatewaySEV.CurrentTCB
	return factor(TierGateway, FactorGWTCBCurrent, Pass,
		fmt.Sprintf("gateway SEV-SNP TCB meets minimums (bl=0x%02x tee=0x%02x snp=0x%02x ucode=0x%02x)",
			tcb.BlSpl, tcb.TeeSpl, tcb.SnpSpl, tcb.UcodeSpl))
}

func evalGatewayTCBNotRevoked(in *ReportInput) []FactorResult {
	if in.GatewayGCPCS != nil {
		return evalGatewayGCPCSTCBNotRevoked(in.GatewayGCPCS)
	}
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		if in.GatewayTDX != nil {
			return factor(TierGateway, FactorGWTCBNotRevoked, NotApplicable,
				"TDX revocation is checked by the Intel PCS collateral")
		}
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail, "no parseable gateway report")
	}
	if in.GatewaySEV.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail,
			fmt.Sprintf("gateway SEV-SNP TCB validation failed: %v", in.GatewaySEV.TCBErr))
	}
	return factor(TierGateway, FactorGWTCBNotRevoked, Pass,
		"gateway SEV-SNP TCB at or above minimum thresholds; AMD CRL not checked")
}

// ---------------------------------------------------------------------------
// Tier 4: Gateway Attestation evaluators for a SEV-SNP gateway
//
// A SEV-SNP gateway proves what the intermediary is. It says nothing about the
// endpoint that ran the model, so the core tier stays empty and fails closed
// unless the provider also supplies backend evidence.
// ---------------------------------------------------------------------------

func evalGatewaySEVParseDependent(in *ReportInput) []FactorResult {
	if in.GatewaySEV.ParseErr != nil {
		return []FactorResult{
			{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail, Detail: fmt.Sprintf("gateway SEV-SNP report parse failed: %v", in.GatewaySEV.ParseErr)},
			{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip, Detail: "gateway report parse failed; cert chain not verified"},
			{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip, Detail: "gateway report parse failed; signature not verified"},
			{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Skip, Detail: "gateway report parse failed; debug flag not checked"},
		}
	}

	results := []FactorResult{{
		Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Pass,
		Detail: fmt.Sprintf("valid gateway SEV-SNP report, measurement: %s...",
			prefixHex(hex.EncodeToString(in.GatewaySEV.Measurement))),
	}}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.GatewaySEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; gateway VCEK cert chain not verified: %v", in.GatewaySEV.FetchErr)})
	case in.GatewaySEV.CertChainErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail,
			Detail: fmt.Sprintf("gateway VCEK cert chain verification failed: %v", in.GatewaySEV.CertChainErr)})
	case in.GatewaySEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass,
			Detail: "gateway certificate chain valid (AMD root CA)"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip,
			Detail: "offline mode; gateway VCEK cert chain not verified (requires AMD KDS)"})
	}

	// Check FetchErr first: CertChainErr and SignatureErr are nil when retrieval failed.
	switch {
	case in.GatewaySEV.FetchErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("SEV-SNP certificate retrieval failed; gateway report signature not verified: %v", in.GatewaySEV.FetchErr)})
	case in.GatewaySEV.SignatureErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("gateway report signature invalid: %v", in.GatewaySEV.SignatureErr)})
	case in.GatewaySEV.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Pass,
			Detail: "gateway SEV-SNP report signature verified"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip,
			Detail: "offline mode; gateway report signature not verified (requires AMD KDS)"})
	}

	if in.GatewaySEV.DebugEnabled {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Fail,
			Detail: "gateway guest policy debug bit is set — debug guest"})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Pass,
			Detail: "gateway debug bit is 0 (production guest)"})
	}
	return results
}

// evalGatewaySEVMeasurement reports the gateway launch measurement against the
// signed reference values. For Tinfoil the comparison is the Sigstore code
// predicate, which describes the router image and no backend image.
func evalGatewaySEVMeasurement(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail, "no parseable gateway report; measurement not checked")
	}
	// An operator allowlist is a stricter pin than the signed reference, so a
	// matching Sigstore predicate does not excuse it.
	// SYNC: evalSEVMeasurement — MRTDAllow holds the SEV launch measurement on
	// both tiers.
	if in.GatewayPolicy.HasMRTDPolicy() {
		measHex := hex.EncodeToString(in.GatewaySEV.Measurement)
		if !containsAllowlist(in.GatewayPolicy.MRTDAllow, measHex) {
			return factor(TierGateway, FactorGWMeasurement, Fail,
				fmt.Sprintf("gateway SEV-SNP launch measurement not in policy allowlist: %s...", prefixHex(measHex)))
		}
	}
	if in.TinfoilSC == nil {
		if in.GatewayPolicy.HasMRTDPolicy() {
			return factor(TierGateway, FactorGWMeasurement, Pass, "gateway SEV-SNP launch measurement policy matched")
		}
		return factor(TierGateway, FactorGWMeasurement, Fail, "no signed reference values for the gateway measurement")
	}
	if in.TinfoilSC.CodeMatch {
		return factor(TierGateway, FactorGWMeasurement, Pass, in.TinfoilSC.CodeMatchDetail)
	}
	if in.TinfoilSC.CodeMatchErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway measurement mismatch: %v", in.TinfoilSC.CodeMatchErr))
	}
	return factor(TierGateway, FactorGWMeasurement, Fail, "gateway measurement not compared")
}

func evalGatewaySEVHardwareConfig(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail, "no parseable gateway report; guest policy not checked")
	}
	if in.GatewaySEV.PolicyErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail,
			fmt.Sprintf("gateway SEV-SNP guest policy validation failed: %v", in.GatewaySEV.PolicyErr))
	}
	return factor(TierGateway, FactorGWHardwareConfig, Pass,
		fmt.Sprintf("gateway SEV-SNP guest policy valid (policy=0x%016x)", in.GatewaySEV.GuestPolicy))
}

func evalGatewaySEVReportDataBinding(in *ReportInput) []FactorResult {
	if in.GatewaySEV == nil || in.GatewaySEV.ParseErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail, "no parseable gateway report; REPORTDATA binding not verified")
	}
	if in.GatewaySEV.ReportDataBindingErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail,
			fmt.Sprintf("gateway REPORTDATA binding failed: %v", in.GatewaySEV.ReportDataBindingErr))
	}
	if in.GatewaySEV.ReportDataBindingDetail != "" {
		return factor(TierGateway, FactorGWReportData, Pass, in.GatewaySEV.ReportDataBindingDetail)
	}
	return factor(TierGateway, FactorGWReportData, Fail, "no REPORTDATA verifier configured for the gateway")
}

// ---------------------------------------------------------------------------
// Tier 4: Gateway Attestation evaluators for a Google Confidential Space gateway
//
// A Confidential Space JWT proves what container image runs on the gateway
// CVM under Google's OIDC attestation service. It proves nothing about the
// downstream model provider that runs inference, so the core tier remains
// unpopulated and fails closed.
// ---------------------------------------------------------------------------

func evalGatewayGCPCSParseDependent(in *ReportInput) []FactorResult {
	cs := in.GatewayGCPCS
	if cs.ParseErr != nil {
		return []FactorResult{
			{Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail, Detail: fmt.Sprintf("gateway Confidential Space JWT parse failed: %v", cs.ParseErr)},
			{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip, Detail: "gateway JWT parse failed; JWKS not checked"},
			{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip, Detail: "gateway JWT parse failed; signature not verified"},
			{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Skip, Detail: "gateway JWT parse failed; debug status not checked"},
		}
	}

	var results []FactorResult
	if cs.ClaimsErr != nil {
		results = append(results, FactorResult{
			Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Fail,
			Detail: fmt.Sprintf("gateway Confidential Space JWT claims invalid: %v", cs.ClaimsErr),
		})
	} else {
		results = append(results, FactorResult{
			Tier: TierGateway, Name: FactorGWQuoteStructure, Status: Pass,
			Detail: fmt.Sprintf("valid gateway Confidential Space JWT (iss=%s, hwmodel=%s, image=%s)",
				cs.Issuer, cs.HWModel, truncDigest(cs.ImageDigest)),
		})
	}

	switch {
	case cs.CertChainErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Fail,
			Detail: fmt.Sprintf("gateway Google Confidential Space JWKS check failed: %v", cs.CertChainErr)})
	case cs.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass,
			Detail: fmt.Sprintf("Google Confidential Space OIDC JWKS key matched (kid=%s; Google OIDC trust root, not direct silicon CA)", cs.KeyID)})
	case cs.Offline:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Skip,
			Detail: "offline mode; Google Confidential Space OIDC JWKS not fetched"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWCertChain, Status: Pass,
			Detail: fmt.Sprintf("Google Confidential Space OIDC JWKS fetched (kid=%s; Google OIDC trust root, not direct silicon CA)", cs.KeyID)})
	}

	switch {
	case cs.SignatureErr != nil:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Fail,
			Detail: fmt.Sprintf("gateway Confidential Space JWT signature invalid: %v", cs.SignatureErr)})
	case cs.OnlineVerified:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Pass,
			Detail: "gateway Confidential Space RS256 JWT signature verified (Google JWKS; not direct silicon CA)"})
	default:
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWQuoteSignature, Status: Skip,
			Detail: "offline mode; gateway Confidential Space JWT signature not verified (requires Google JWKS)"})
	}

	if cs.DebugEnabled {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Fail,
			Detail: cs.DebugDetail})
	} else {
		results = append(results, FactorResult{Tier: TierGateway, Name: FactorGWDebugDisabled, Status: Pass,
			Detail: cs.DebugDetail})
	}
	return results
}

func evalGatewayGCPCSMeasurement(in *ReportInput) []FactorResult {
	cs := in.GatewayGCPCS
	if cs == nil || cs.ParseErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail, "no parseable gateway JWT; container image digest not checked")
	}
	if in.GatewayPolicy.HasImageDigestPolicy() {
		digest := strings.ToLower(strings.TrimSpace(cs.ImageDigest))
		if !containsAllowlist(in.GatewayPolicy.ImageDigestAllow, digest) {
			return factor(TierGateway, FactorGWMeasurement, Fail,
				fmt.Sprintf("gateway image digest %s not in configured policy allowlist", truncDigest(digest)))
		}
	}
	if cs.MeasurementErr != nil {
		return factor(TierGateway, FactorGWMeasurement, Fail,
			fmt.Sprintf("gateway container image policy failed: %v", cs.MeasurementErr))
	}
	if cs.MeasurementChecked {
		return factor(TierGateway, FactorGWMeasurement, Pass, cs.MeasurementDetail)
	}
	if in.GatewayPolicy.HasImageDigestPolicy() {
		return factor(TierGateway, FactorGWMeasurement, Pass,
			fmt.Sprintf("gateway image digest %s matches configured policy allowlist", truncDigest(cs.ImageDigest)))
	}
	if cs.Offline {
		return factor(TierGateway, FactorGWMeasurement, Skip,
			"offline mode; gateway release manifest not fetched (configure gateway_image_digest_allow to verify offline)")
	}
	return factor(TierGateway, FactorGWMeasurement, Fail, "no gateway image digest policy configured")
}

func evalGatewayGCPCSHardwareConfig(in *ReportInput) []FactorResult {
	cs := in.GatewayGCPCS
	if cs == nil || cs.ParseErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail, "no parseable gateway JWT; Confidential Space platform claims not checked")
	}
	if cs.HWModelErr != nil {
		return factor(TierGateway, FactorGWHardwareConfig, Fail,
			fmt.Sprintf("gateway Confidential Space platform config invalid: %v", cs.HWModelErr))
	}
	return factor(TierGateway, FactorGWHardwareConfig, Pass,
		fmt.Sprintf("gateway Confidential Space %s (swname=%s, secboot=true)", cs.HWModel, cs.SWName))
}

func evalGatewayGCPCSReportDataBinding(in *ReportInput) []FactorResult {
	cs := in.GatewayGCPCS
	if cs == nil || cs.ParseErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail, "no parseable gateway JWT; eat_nonce binding not verified")
	}
	if cs.ReportDataBindingErr != nil {
		return factor(TierGateway, FactorGWReportData, Fail,
			fmt.Sprintf("gateway Confidential Space eat_nonce binding failed: %v", cs.ReportDataBindingErr))
	}
	if cs.ReportDataBindingDetail != "" {
		return factor(TierGateway, FactorGWReportData, Pass, cs.ReportDataBindingDetail)
	}
	return factor(TierGateway, FactorGWReportData, Fail, "gateway Confidential Space eat_nonce binding not verified")
}

func evalGatewayGCPCSTCBCurrent(cs *GCPCSVerifyResult) []FactorResult {
	if cs == nil || cs.ParseErr != nil {
		return factor(TierGateway, FactorGWTCBCurrent, Fail, "no parseable gateway JWT; TCB status not extracted")
	}
	if cs.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBCurrent, Fail,
			fmt.Sprintf("gateway Confidential Space TCB check failed: %v", cs.TCBErr))
	}
	if cs.TCBStatus == "" {
		return factor(TierGateway, FactorGWTCBCurrent, NotApplicable,
			"Google Confidential Space JWT does not report TCB status claims for "+cs.HWModel)
	}
	return factor(TierGateway, FactorGWTCBCurrent, Pass,
		fmt.Sprintf("Google Confidential Space reports TDX TCB status %s (eval_data=%d, date=%s; attested by Google OIDC token, not direct Intel PCS)",
			cs.TCBStatus, cs.TCBEvalDataNum, cs.TCBDate))
}

func evalGatewayGCPCSTCBNotRevoked(cs *GCPCSVerifyResult) []FactorResult {
	if cs == nil || cs.ParseErr != nil {
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail, "no parseable gateway JWT; TCB revocation status not extracted")
	}
	if cs.TCBErr != nil {
		return factor(TierGateway, FactorGWTCBNotRevoked, Fail,
			fmt.Sprintf("gateway Confidential Space TCB revocation check failed: %v", cs.TCBErr))
	}
	if cs.TCBStatus == "" {
		return factor(TierGateway, FactorGWTCBNotRevoked, NotApplicable,
			"Google Confidential Space JWT does not report TCB revocation claims for "+cs.HWModel)
	}
	return factor(TierGateway, FactorGWTCBNotRevoked, Pass,
		fmt.Sprintf("Google Confidential Space reports TDX TCB status %s (not revoked; attested by Google OIDC token, not direct Intel PCS)", cs.TCBStatus))
}

// composeManagerPending returns the failure of the compose-manager evidence
// before its own checks: not applicable to a format other than NEAR, Fail
// when it was not verified, did not parse or its quote did not parse.
func composeManagerPending(in *ReportInput, name string) []FactorResult {
	switch r := in.ComposeManager; {
	case in.Raw == nil || in.Raw.BackendFormat != FormatNear:
		return factor(TierSupplyChain, name, NotApplicable, "compose-manager attestation is NEAR-specific")
	case r == nil:
		return factor(TierSupplyChain, name, Fail, "compose_manager_attestation was not verified")
	case r.Err != nil:
		return factor(TierSupplyChain, name, Fail, r.Err.Error())
	case r.Quote.ParseErr != nil:
		return factor(TierSupplyChain, name, Fail, fmt.Sprintf("compose-manager quote did not parse: %v", r.Quote.ParseErr))
	}
	return nil
}

// composeManagerQuoteErr returns why the compose-manager quote does not bind
// its action log to the instance and the client nonce, or nil.
func composeManagerQuoteErr(r *ComposeManagerResult) error {
	q := r.Quote
	switch {
	case q.CertChainErr != nil:
		return fmt.Errorf("compose-manager quote certificate chain: %w", q.CertChainErr)
	case q.SignatureErr != nil:
		return fmt.Errorf("compose-manager quote signature: %w", q.SignatureErr)
	case q.DebugEnabled:
		return errors.New("compose-manager quote has the TD debug bit set")
	case r.MeasurementErr != nil:
		return fmt.Errorf("compose-manager quote does not have the measurements of a verified instance quote: %w", r.MeasurementErr)
	case r.BindErr != nil:
		return r.BindErr
	}
	return nil
}

// evalComposeManagerQuote checks the compose-manager quote of a NEAR model
// entry: Intel certificate chain and signature, debug off, every TD
// measurement equal to the verified instance quote, and REPORTDATA equal to
// sha256(canonical action log) || client nonce.
func evalComposeManagerQuote(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMQuote); f != nil {
		return f
	}
	if err := composeManagerQuoteErr(in.ComposeManager); err != nil {
		return factor(TierSupplyChain, FactorCMQuote, Fail, err.Error())
	}
	return factor(TierSupplyChain, FactorCMQuote, Pass, fmt.Sprintf(
		"compose-manager quote: Intel chain and signature valid, debug off, same measurements as the verified instance quote (MRTD, MRSEAM, MRSIGNERSEAM, MRCONFIGID, MROWNER, MROWNERCONFIG, RTMR0-3, TD_ATTRIBUTES, XFAM, TEE_TCB_SVN), REPORTDATA = sha256(%d actions) || client nonce",
		len(in.ComposeManager.Actions)))
}

// evalComposeManagerTCB checks the Intel PCS collateral and TCB status of
// the compose-manager quote.
func evalComposeManagerTCB(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMTCB); f != nil {
		return f
	}
	q := in.ComposeManager.Quote
	switch {
	case q.CollateralErr != nil:
		return factor(TierSupplyChain, FactorCMTCB, Fail, fmt.Sprintf("Intel PCS collateral: %v", q.CollateralErr))
	case q.TcbStatus == "":
		return factor(TierSupplyChain, FactorCMTCB, Skip, "offline; Intel PCS collateral not fetched")
	case q.TcbStatus != pcs.TcbComponentStatusUpToDate:
		return factor(TierSupplyChain, FactorCMTCB, Fail, fmt.Sprintf("compose-manager quote TCB status: %s", q.TcbStatus))
	}
	return factor(TierSupplyChain, FactorCMTCB, Pass, "compose-manager quote TCB is UpToDate per Intel PCS")
}

// evalComposeManagerActions checks what the bound action log runs: every
// compose file it stages or brings up hashes to the file that GitHub serves
// at its commit under nearai/cvm-compose-files, and pins every service
// image by digest; every compose-manager it starts is
// nearaidev/compose-manager pinned by digest.
func evalComposeManagerActions(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMActions); f != nil {
		return f
	}
	r := in.ComposeManager
	if err := composeManagerQuoteErr(r); err != nil {
		return factor(TierSupplyChain, FactorCMActions, Fail, "action log is not bound to a verified compose-manager quote: "+err.Error())
	}
	if r.SourceErr != nil {
		return factor(TierSupplyChain, FactorCMActions, Fail, r.SourceErr.Error())
	}
	return factor(TierSupplyChain, FactorCMActions, Pass, fmt.Sprintf(
		"%d actions bound by the compose-manager quote; %d compose files, each served by GitHub at its commit under %s (a fork's commit included) with its bytes and every service image pinned by digest (command, entrypoint, volumes, privileges and image repository not checked); last started %s",
		len(r.Actions), len(r.Deployments), ComposeFilesRepo, r.Running))
}
