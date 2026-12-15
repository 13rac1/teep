package attestation

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// aci_session_host_attested passes when the evidence of every pinned session
// covers the model host, fails when a pinned session has the evidence of a
// gateway, and is skipped when no session is pinned. Phala Cloud allows it
// to fail, so a model that only a gateway session serves is reported and
// not blocked.
func TestEvalACISessionHost(t *testing.T) {
	if !slices.Contains(PhalaCloudACIDefaultAllowFail, FactorACISessionHost) {
		t.Fatal("aci_session_host_attested must be allowed to fail for Phala Cloud")
	}
	if !slices.Contains(KnownFactors, FactorACISessionHost) {
		t.Fatal("aci_session_host_attested is not in KnownFactors")
	}
	const near = "private-ai-verifier/near-ai-gateway/v1"
	host := ACIPinnedSession{ID: "h", VerifierID: "private-ai-verifier/phala-direct/v1"}
	gateway := ACIPinnedSession{ID: "g", VerifierID: near, GatewayScope: true}
	canonical := &RawAttestation{ACICanonicalReport: true}
	for _, tc := range []struct {
		name     string
		raw      *RawAttestation
		sessions *ACISessionResult
		status   Status
		detail   string
	}{
		{"not canonical", &RawAttestation{}, &ACISessionResult{Pinned: []ACIPinnedSession{host}}, NotApplicable, "not the canonical"},
		{"not audited", canonical, nil, Skip, "no attested session is pinned"},
		{"fetch error", canonical, &ACISessionResult{Err: errors.New("list")}, Skip, "no attested session is pinned"},
		{"none pinned", canonical, &ACISessionResult{}, Skip, "no attested session is pinned"},
		{"model host", canonical, &ACISessionResult{Pinned: []ACIPinnedSession{host, host}}, Pass, "each of the 2 pinned sessions covers the model host"},
		{"gateway", canonical, &ACISessionResult{Pinned: []ACIPinnedSession{gateway}}, Fail, "1 of 1 pinned sessions have the evidence of a gateway (" + near + ")"},
		{"gateway twice", canonical, &ACISessionResult{Pinned: []ACIPinnedSession{gateway, gateway}}, Fail, "2 of 2 pinned sessions have the evidence of a gateway (" + near + "), not"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evalACISessionHost(&ReportInput{Raw: tc.raw, ACISessions: tc.sessions})
			if len(got) != 1 || got[0].Name != FactorACISessionHost || got[0].Status != tc.status || !strings.Contains(got[0].Detail, tc.detail) {
				t.Fatalf("factor = %+v, want status %v with %q", got, tc.status, tc.detail)
			}
		})
	}
}

// A failed aci_session_host_attested does not block a Phala Cloud report
// with its default allow_fail list.
func TestACISessionHostAllowedForPhalaCloud(t *testing.T) {
	report := BuildReport(&ReportInput{
		Provider:  "phalacloud",
		Model:     "m",
		Raw:       &RawAttestation{ACICanonicalReport: true},
		AllowFail: PhalaCloudACIDefaultAllowFail,
		ACISessions: &ACISessionResult{Pinned: []ACIPinnedSession{
			{ID: "g", VerifierID: "private-ai-verifier/near-ai-gateway/v1", GatewayScope: true},
		}},
	})
	for _, f := range report.Factors {
		if f.Name != FactorACISessionHost {
			continue
		}
		if f.Status != Fail || f.Enforced {
			t.Fatalf("factor = %+v, want an allowed failure", f)
		}
		return
	}
	t.Fatal("aci_session_host_attested is not in the report")
}
