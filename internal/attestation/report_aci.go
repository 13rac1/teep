package attestation

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// ACIReportState holds the ACI/1-specific keyset, session, and receipt state
// attached to a VerificationReport. It is nil for non-ACI formats.
type ACIReportState struct {
	Compatibility        bool
	unlistedIdentityOnly bool

	// KeysetDigest is the workload keyset digest that the gateway quote
	// binds, set only for the canonical ACI/1 report (Raw.ACICanonicalReport).
	// An inference response must serve the same X-ACI-Keyset-Digest
	// (SEE: CheckServedKeysetDigest).
	KeysetDigest string
	// V2Permitted applies only to this canonical keyset.
	V2Permitted bool
	V21Key      string
	V21KeyID    string

	// SessionIDs lists the attested sessions that passed the audit; each
	// request pins them (aci_session_ids, ACI/1 §5.3). Set only for the
	// canonical ACI/1 report.
	SessionIDs []string

	// PinnedSessions holds the same sessions with their periods, for
	// receipt verification.
	PinnedSessions []ACIPinnedSession

	// ReceiptKeys are the receipt keys of the verified keyset, for
	// receipt verification; set only for the canonical ACI/1 report.
	// KeysetNotAfter is the keyset not_after (unix seconds) of every
	// ACI/1 report (ACIKeysetExpired).
	ReceiptKeys    []ACIReceiptKey
	KeysetNotAfter int64
}

// Clone returns a deep copy of s, or nil when s is nil.
func (s *ACIReportState) Clone() *ACIReportState {
	if s == nil {
		return nil
	}
	dst := *s
	dst.SessionIDs = slices.Clone(s.SessionIDs)
	dst.PinnedSessions = slices.Clone(s.PinnedSessions)
	dst.ReceiptKeys = slices.Clone(s.ReceiptKeys)
	return &dst
}

// aciCustodyUsable reports whether ACI/1 key custody passes or qualifies for
// an explicit allow_fail identity waiver on an authenticated gateway.
// Only an unlisted KMS root and app ID pair qualifies; expired, >365-day,
// malformed, or bad-signature keysets are never waived.
func aciCustodyUsable(factors []FactorResult, unlistedIdentityOnly bool) (ok, gatewayUnauthenticated bool) {
	for _, f := range factors {
		if f.Name != FactorACIKeyCustody {
			continue
		}
		if f.Status == Pass {
			return true, false
		}
		if f.Status == Fail && !f.Enforced && unlistedIdentityOnly {
			if !authenticatedACIGateway(factors) {
				return false, true
			}
			return true, false
		}
		return false, false
	}
	return false, false
}

// ValidateCompatibilityKey applies the same custody policy to standalone
// probes and proxy encryption. An identity exception cannot replace a
// verified gateway quote, its key binding or the measured app ID.
func (r *VerificationReport) ValidateCompatibilityKey() error {
	if r == nil {
		return errors.New("verification report is nil")
	}
	if r.ACI == nil || !r.ACI.Compatibility {
		return nil
	}
	if !r.ReportDataBindingPassed() {
		return errors.New("ACI compatibility key is not bound by REPORTDATA")
	}
	ok, unauthGW := aciCustodyUsable(r.Factors, r.ACI.unlistedIdentityOnly)
	if unauthGW {
		return errors.New("ACI custody exception requires authenticated gateway evidence")
	}
	if !ok {
		return errors.New("ACI compatibility key lacks usable custody evidence")
	}
	return nil
}

// ValidateACISuite checks canonical E2EE eligibility before publication
// or a standalone probe. Both canonical v2 and v2.1 require usable custody
// (passing, or an explicit allow_fail waiver restricted to an unlisted KMS
// identity on an authenticated gateway); expired or >365-day keysets are
// never waived. The derivation exception applies only after the quote and
// both KMS chains authenticate the required evidence.
func (r *VerificationReport) ValidateACISuite() error {
	if r == nil || r.BackendFormat != FormatACI1 || r.ACI == nil {
		return errors.New("canonical ACI report required")
	}
	if r.ACI.V2Permitted {
		if r.ACI.V21Key != "" || r.ACI.V21KeyID != "" {
			return errors.New("conflicting ACI encryption suites")
		}
		ok, unauthGW := aciCustodyUsable(r.Factors, r.ACI.unlistedIdentityOnly)
		if unauthGW {
			return errors.New("ACI custody exception requires authenticated gateway evidence")
		}
		if !ok {
			return errors.New("canonical ACI v2 key lacks usable custody evidence")
		}
		return nil
	}
	if r.ACI.V21Key == "" || r.ACI.V21KeyID == "" {
		return errors.New("canonical ACI keyset does not permit v2 and has no authenticated v2.1 key")
	}
	ok, unauthGW := aciCustodyUsable(r.Factors, r.ACI.unlistedIdentityOnly)
	if unauthGW {
		return errors.New("ACI custody exception requires authenticated gateway evidence")
	}
	if !ok {
		return errors.New("canonical ACI v2.1 key lacks usable custody evidence")
	}
	for _, f := range r.Factors {
		if f.Name == FactorACIX25519Derivation && f.Status == Fail && !f.Enforced {
			return nil
		}
	}
	return errors.New("ACI v2.1 X25519 key derivation is unverified and requires an explicit policy exception")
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
	return r.ACI == nil || r.ACI.KeysetNotAfter <= 0 || now.Unix() >= r.ACI.KeysetNotAfter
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
	if report == nil || report.ACI == nil || report.ACI.KeysetDigest == "" {
		return false, nil
	}
	served := header.Values("X-Aci-Keyset-Digest")
	if len(served) > 1 {
		return false, errors.New("inference response carries multiple X-ACI-Keyset-Digest values")
	}
	if len(served) == 0 || served[0] == "" {
		return false, errors.New("inference response carries no X-ACI-Keyset-Digest")
	}
	return subtle.ConstantTimeCompare([]byte(served[0]), []byte(report.ACI.KeysetDigest)) != 1, nil
}

// ACIReceiptResult holds the verification outcome of the signed ACI/1
// receipt of a response: its presence, signature, keyset, session and
// hashes (ACI/1 §9.3).
type ACIReceiptResult struct {
	// TransformationVerified requires a verified receipt and a final
	// request hash that teep reproduced independently.
	TransformationVerified bool
	// Err is set when the receipt is missing, malformed, forged or cites a
	// session that teep did not pin.
	Err error
	// Detail describes a verified receipt.
	Detail string
	// UnknownCount excludes untrusted member names from diagnostics.
	UnknownCount int
}

// ACIKeysetResult holds the result of ACI/1 workload keyset verification:
// the JCS keyset digest recompute, the check that the E2EE signing key teep
// encrypts to is a member of the keyset, and the dstack-KMS custody chain
// from an accepted KMS root to that key. Nil for non-ACI/1 attestation
// formats. SEE: aci.VerifyKeyset.
type ACIKeysetResult struct {
	// Both signatures yielded keys, but the recovered root and app ID
	// are not an approved pair. All other keyset checks passed.
	UnlistedIdentityOnly bool
	// The X25519 role and its counterpart signatures matched the selected
	// key. The quote must still authenticate the keyset and application.
	ACIV21Key            string
	ACIV21KeyID          string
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
	// Checked names the checks that the audit made for every pinned
	// session. aci_session_verified lists them. They do not pass the
	// factors of the inference host, which keep their own results.
	Checked []string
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
	VerifierID    string
	EstablishedAt int64
	ExpiresAt     int64
	// GatewayScope is true when the evidence of the session covers a
	// gateway and not the model host to which the gateway forwards the
	// request. aci_session_host_attested fails for it.
	GatewayScope bool
}

// ACISessionRefusal names a session that teep did not pin, and why.
type ACISessionRefusal struct {
	ID         string
	VerifierID string
	Reason     string
	Err        error
}

// authenticatedACIGateway checks the quote, debug-disabled state, client
// binding, and event log that supplies the application ID for custody.
func authenticatedACIGateway(factors []FactorResult) bool {
	for _, name := range []string{
		FactorGWQuotePresent,
		FactorGWQuoteStructure,
		FactorGWCertChain,
		FactorGWQuoteSignature,
		FactorGWDebugDisabled,
		FactorGWReportData,
		FactorGWEventLogIntegrity,
	} {
		if !slices.ContainsFunc(factors, func(f FactorResult) bool { return f.Name == name && f.Status == Pass }) {
			return false
		}
	}
	return true
}

// Only canonical REPORTDATA binds the X25519 key. The event log
// authenticates the application used to verify the two KMS chains.
// Keep the key out of the authorization when any binding is missing,
// even if policy allows that failure; only an explicit allow_fail
// waiver for an unlisted KMS identity on an authenticated gateway
// qualifies for custody.
func authenticatedACIV21Key(in *ReportInput, factors []FactorResult, unlistedIdentityOnly bool) (key, keyID string) {
	if in.Raw == nil || !in.Raw.ACICanonicalReport || in.Raw.ACIV2Permitted || in.Raw.ACIV21Key == "" || in.ACIKeyset == nil || in.GatewayTDX == nil || in.GatewaySEV != nil {
		return "", ""
	}
	ks := in.ACIKeyset
	if ks.ACIV21KeyID == "" || ks.ACIV21KeyID != in.Raw.ACIV21KeyID || subtle.ConstantTimeCompare([]byte(ks.ACIV21Key), []byte(in.Raw.ACIV21Key)) != 1 {
		return "", ""
	}
	if !authenticatedACIGateway(factors) {
		return "", ""
	}
	if !slices.ContainsFunc(factors, func(f FactorResult) bool { return f.Name == FactorACIKeysetBinding && f.Status == Pass }) {
		return "", ""
	}
	if ok, _ := aciCustodyUsable(factors, unlistedIdentityOnly); !ok {
		return "", ""
	}
	return ks.ACIV21Key, ks.ACIV21KeyID
}

// compatibility quote can pass its own binding check without doing this.
func evalACIKeysetBinding(in *ReportInput) []FactorResult {
	const name = FactorACIKeysetBinding
	if in == nil || in.Raw == nil {
		return factor(TierBinding, name, Fail, "no raw attestation for ACI keyset binding")
	}
	raw := in.Raw
	quote := in.GatewayTDX
	switch {
	case raw.BackendFormat != FormatACI1:
		return factor(TierBinding, name, NotApplicable, "not ACI/1 format")
	case !raw.ACICanonicalReport:
		return factor(TierBinding, name, Fail, "compatibility REPORTDATA omits the workload keyset digest")
	case raw.GatewayIntelQuote == "" || quote == nil || in.GatewaySEV != nil || quote.ParseErr != nil || quote.CertChainErr != nil || quote.SignatureErr != nil || quote.DebugEnabled:
		return factor(TierBinding, name, Fail, "no verified non-debug gateway TDX quote for the workload keyset")
	case raw.ACIWorkloadKeyset == nil || raw.ACIWorkloadKeysetDigest == "" || quote.ReportDataBindingErr != nil || quote.ReportDataBindingDetail == "":
		return factor(TierBinding, name, Fail, "gateway REPORTDATA did not verify the workload keyset digest and client nonce")
	default:
		return factor(TierBinding, name, Pass, "gateway quote binds the workload keyset digest and client nonce")
	}
}

// evalACIKeyCustody checks the signing key and the applicable KMS chains.
// In a canonical v2.1 keyset the second signature covers a secp256k1
// counterpart. The gateway quote binds the X25519 key through the keyset
// digest. See evalACIX25519Derivation for the separate derivation check.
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
// are the verified upstreams of the request. The detail lists the checks
// that the audit made for every pinned session. The factors of the inference
// host do not take their result from these checks: the audit uses built-in
// measurement lists and the session nonce, not the configured allowlists and
// the client nonce.
func evalACISessionVerified(in *ReportInput) []FactorResult {
	if in.Raw.IsACICompatibility() {
		return factor(TierBinding, FactorACISessionVerified, Fail, "no verified session for this compatibility route")
	}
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
		fmt.Sprintf("%d attested sessions pinned (%d refused%s). The audit of each checked: %s. It does not check the workload policy",
			len(s.Pinned), len(s.Refused), refusalSummary(s.Refused), strings.Join(s.Checked, "; ")))
}

// evalACISessionHost states whether the evidence of every pinned session
// covers the model host that serves the request. The evidence of a
// gateway-scope session (the NEAR AI gateway) covers the gateway, which
// forwards the request to a model host that no evidence covers, and has no
// GPU evidence. Skip on canonical routes when no session is pinned. aci_session_verified
// reports that. The Phala Cloud audit pins gateway-scope sessions only when
// the session list holds no session of a model host, so its pinned set is
// all of one scope; the count and the list of verifiers also state a mixed
// set correctly.
func evalACISessionHost(in *ReportInput) []FactorResult {
	if in.Raw.IsACICompatibility() {
		return factor(TierBinding, FactorACISessionHost, Fail, "no session evidence for the serving host")
	}
	if in.Raw == nil || !in.Raw.ACICanonicalReport {
		return factor(TierBinding, FactorACISessionHost, NotApplicable,
			"not the canonical ACI/1 report")
	}
	s := in.ACISessions
	if s == nil || s.Err != nil || len(s.Pinned) == 0 {
		return factor(TierBinding, FactorACISessionHost, Skip,
			"no attested session is pinned; aci_session_verified states why")
	}
	var gateway []string
	for _, p := range s.Pinned {
		if p.GatewayScope {
			gateway = append(gateway, p.VerifierID)
		}
	}
	if len(gateway) > 0 {
		slices.Sort(gateway)
		return factor(TierBinding, FactorACISessionHost, Fail,
			fmt.Sprintf("%d of %d pinned sessions have the evidence of a gateway (%s), not of the model host to which the gateway forwards the request; no evidence covers that host or its GPUs",
				len(gateway), len(s.Pinned), strings.Join(slices.Compact(gateway), ", ")))
	}
	return factor(TierBinding, FactorACISessionHost, Pass,
		fmt.Sprintf("the evidence of each of the %d pinned sessions covers the model host", len(s.Pinned)))
}

// The KMS signature covers the secp256k1 counterpart. It does not
// establish that the same secret produced the X25519 key.
func evalACIX25519Derivation(in *ReportInput) []FactorResult {
	if in.Raw == nil || !in.Raw.ACICanonicalReport || in.Raw.ACIV21Key == "" {
		return factor(TierBinding, FactorACIX25519Derivation, NotApplicable, "no canonical ACI v2.1 key")
	}
	return factor(TierBinding, FactorACIX25519Derivation, Fail,
		"no proof that the X25519 key derives from the secret of the KMS-signed secp256k1 counterpart")
}

// IsACICompatibility identifies either reseller response format.
func (r *RawAttestation) IsACICompatibility() bool {
	return r != nil && r.BackendFormat == FormatACI1 && !r.ACICanonicalReport
}

// An enforced requirement must block before dispatch. A compatibility
// exchange has no receipt path that could satisfy a deferred requirement.
func compatibilityResponse(name string, t *E2EETestResult) FactorResult {
	f := FactorResult{Tier: TierBinding, Name: name, Status: Skip, Detail: "compatibility route lacks signed response evidence, no completed exchange"}
	if t != nil && t.Attempted && !t.NoAPIKey && t.Err == nil {
		f.Status = Fail
		f.Detail = "no verified receipt for this compatibility response"
		if name == FactorACIRequestTransformationVerified {
			f.Detail = "no signed request.forwarded hash for this compatibility response"
		}
	}
	return f
}

func evalACITransformation(in *ReportInput) []FactorResult {
	if in.Raw.IsACICompatibility() {
		return []FactorResult{compatibilityResponse(FactorACIRequestTransformationVerified, in.E2EETest)}
	}
	if in.Raw == nil || !in.Raw.ACICanonicalReport {
		return factor(TierBinding, FactorACIRequestTransformationVerified, NotApplicable, "not the canonical ACI/1 report")
	}
	return []FactorResult{aciTransformationFactor(in.E2EETest, "teep serve checks the forwarded request hash on each response")}
}

func aciTransformationFactor(t *E2EETestResult, noProbe string) FactorResult {
	f := FactorResult{Tier: TierBinding, Name: FactorACIRequestTransformationVerified, Status: Fail}
	switch {
	case t != nil && t.RecordedTransformationFailure:
		f.Detail = "recorded failure to verify the forwarded request"
	case t == nil || t.Receipt == nil:
		f.Status, f.Deferred, f.Detail = Skip, true, aciReceiptFactor(t, noProbe).Detail
	case t.Receipt.Err != nil:
		f.Detail = "no verified receipt for the forwarded request"
	case !t.Receipt.TransformationVerified:
		f.Detail = "cannot reproduce the final request after session pin removal"
	default:
		f.Status, f.Detail = Pass, "forwarded hash matches the request after session pin removal"
	}
	return f
}

// evalACIReceiptVerified states whether the receipt of the teep verify
// probe passed the cryptographic receipt check. On canonical routes teep serve checks the
// receipt of every response and fails the response otherwise; its report
// has no probe, so the factor is a deferred Skip there, as it is without an
// API key or when the probe failed before the receipt check (e2ee_usable
// reports that failure).
func evalACIReceiptVerified(in *ReportInput) []FactorResult {
	if in.Raw.IsACICompatibility() {
		return []FactorResult{compatibilityResponse(FactorACIReceiptVerified, in.E2EETest)}
	}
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
	if t.Receipt.UnknownCount > 0 {
		detail += fmt.Sprintf(". Unchecked members: %d", t.Receipt.UnknownCount)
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
