package attestation

import (
	"strings"
	"testing"
	"time"
)

func TestAdmit(t *testing.T) {
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)

	baseReport := func() *VerificationReport {
		return &VerificationReport{
			Provider:      "venice",
			Model:         "m1",
			BackendFormat: FormatDstack,
			Factors: []FactorResult{
				{Name: FactorTEEReportData, Status: Pass},
			},
		}
	}

	if err := Admit(nil, AdmissionTime{}, AdmissionPolicy{}, now); err == nil {
		t.Error("Admit accepted nil report")
	}

	if err := Admit(baseReport(), AdmissionTime{}, AdmissionPolicy{
		ExpectedProvider: "venice", ExpectedModel: "m1", RequireE2EE: true,
	}, now); err != nil {
		t.Fatalf("Admit valid report failed: %v", err)
	}

	if err := Admit(baseReport(), AdmissionTime{}, AdmissionPolicy{ExpectedProvider: "other"}, now); err == nil {
		t.Error("Admit accepted mismatched provider")
	}
	if err := Admit(baseReport(), AdmissionTime{}, AdmissionPolicy{ExpectedModel: "other"}, now); err == nil {
		t.Error("Admit accepted mismatched model")
	}

	blocked := baseReport()
	blocked.Factors = []FactorResult{{Name: FactorTEEReportData, Status: Fail, Enforced: true}}
	blocked.EnforcedFailed = 1
	if err := Admit(blocked, AdmissionTime{}, AdmissionPolicy{}, now); err == nil {
		t.Error("Admit accepted blocked report without Force")
	}
	if err := Admit(blocked, AdmissionTime{}, AdmissionPolicy{Force: true}, now); err != nil {
		t.Errorf("Admit with Force rejected blocked report: %v", err)
	}

	expiredNRAS := AdmissionTime{expires: now}
	if err := Admit(baseReport(), expiredNRAS, AdmissionPolicy{}, now); err == nil || !strings.Contains(err.Error(), "NRAS") {
		t.Errorf("Admit expired NRAS = %v, want NRAS error", err)
	}

	aciReport := baseReport()
	aciReport.BackendFormat = FormatACI1
	aciReport.E2EEBindingFactor = FactorGWReportData
	aciReport.Factors = []FactorResult{{Name: FactorGWReportData, Status: Pass}}
	aciReport.ACI = &ACIReportState{KeysetNotAfter: now.Unix()}
	if err := Admit(aciReport, AdmissionTime{}, AdmissionPolicy{}, now); err == nil || !strings.Contains(err.Error(), "passed before publication") {
		t.Errorf("Admit expired ACI keyset = %v, want expiry error", err)
	}
	aciReport.ACI.KeysetNotAfter = 0
	if err := Admit(aciReport, AdmissionTime{}, AdmissionPolicy{}, now); err == nil || !strings.Contains(err.Error(), "no valid not_after") {
		t.Errorf("Admit zero ACI keyset = %v, want missing not_after error", err)
	}

	noBinding := baseReport()
	noBinding.Factors = []FactorResult{{Name: FactorTEEReportData, Status: Fail}}
	if err := Admit(noBinding, AdmissionTime{}, AdmissionPolicy{RequireKeyBinding: true}, now); err == nil || !strings.Contains(err.Error(), "does not authenticate the model key") {
		t.Errorf("Admit without REPORTDATA binding = %v, want binding error", err)
	}

	tlsReport := baseReport()
	if err := Admit(tlsReport, AdmissionTime{}, AdmissionPolicy{RequireTLSIdentity: true, ExpectedAuthority: "api.example"}, now); err == nil {
		t.Error("Admit accepted missing TLS transport identity")
	}
}
