package attestation

import (
	"slices"
	"strings"
	"testing"
)

// The checks of the session audit appear only in the detail of
// aci_session_verified. The factors of the inference host keep their own
// results: with no quote of the inference host they fail, allowed by the
// Phala Cloud policy, and a user who enforces tee_measurement with a narrow
// mrtd_allow is still blocked, although the audit checked the MRTD against
// its built-in list.
func TestACISessionChecksDoNotPassHostFactors(t *testing.T) {
	nonce := NewNonce()
	checked := []string{"TDX quote structure, certificate chain, signature and debug bit", "MRTD and MRSEAM in the built-in list of the upstream"}
	build := func(allowFail []string, policy MeasurementPolicy) *VerificationReport {
		raw := buildMinimalRaw(nonce, validSigningKey(t))
		raw.ACICanonicalReport = true
		raw.IntelQuote = ""
		return BuildReport(&ReportInput{Provider: "phalacloud", Model: "m", Raw: raw, Nonce: nonce, AllowFail: allowFail, Policy: policy,
			ACISessions: &ACISessionResult{Pinned: []ACIPinnedSession{{ID: "s1"}, {ID: "s2"}}, Checked: checked}})
	}

	r := build(PhalaCloudACIDefaultAllowFail, MeasurementPolicy{})
	if f := findFactor(t, r, FactorACISessionVerified); f.Status != Pass || !f.Enforced ||
		!strings.Contains(f.Detail, "2 attested sessions pinned (0 refused). The audit of each checked: "+strings.Join(checked, "; ")+". It does not check the workload policy") {
		t.Errorf("aci_session_verified: %+v, want an enforced pass that lists the checks", f)
	}
	for _, name := range []string{FactorTEEQuotePresent, FactorTEECertChain, FactorTEEQuoteSignature, FactorTEEMeasurement,
		FactorTEEReportData, FactorTEETCBCurrent, FactorNvidiaSignature, FactorNvidiaClaims, FactorComposeBinding, FactorEventLogIntegrity} {
		if f := findFactor(t, r, name); f.Status == Pass || f.Enforced || strings.Contains(f.Detail, FactorACISessionVerified) {
			t.Errorf("%s: %+v, want its own allowed failure", name, f)
		}
	}

	// With no host quote, an enforced tee_measurement blocks: a pinned
	// session does not stand in for it.
	enforced := slices.DeleteFunc(slices.Clone(PhalaCloudACIDefaultAllowFail), func(f string) bool { return f == FactorTEEMeasurement })
	r = build(enforced, MeasurementPolicy{})
	if f := findFactor(t, r, FactorTEEMeasurement); f.Status != Fail || !f.Enforced || !r.Blocked() {
		t.Errorf("enforced tee_measurement without a host quote: %+v blocked=%v, want an enforced failure that blocks", f, r.Blocked())
	}
}
