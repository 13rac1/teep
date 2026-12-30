package attestation

import (
	"strings"
	"testing"
)

func TestGatewayRepositoryRecognition(t *testing.T) {
	policy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "org/model", ModelTier: true, Provenance: ComposeBindingOnly}, {Repo: "org/proxy", GatewayTier: true, Provenance: ComposeBindingOnly}}}
	for _, tc := range []struct {
		name           string
		model, gateway []string
		want           Status
		details        []string
	}{
		{"absent model", nil, []string{"org/proxy"}, Fail, []string{"no attested model", "1 gateway component"}},
		{"missing both", nil, nil, Fail, []string{"no attested model", "no attested gateway"}},
		{"unknown gateway", nil, []string{"org/unknown"}, Fail, []string{"no attested model", "org/unknown"}},
		{"mixed", []string{"org/model"}, []string{"org/one", "org/proxy", "org/two"}, Fail, []string{"1 model component", "org/one", "org/two"}},
		{"unknown both", []string{"org/other"}, []string{"org/one", "org/two"}, Fail, []string{"org/other", "org/one", "org/two"}},
		{"recognized", []string{"org/model"}, []string{"org/proxy"}, Pass, []string{"1 model component", "1 gateway component"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, allow := range []bool{true, false} {
				in := &ReportInput{Raw: &RawAttestation{}, ImageRepos: tc.model, GatewayImageRepos: tc.gateway, SupplyChainPolicy: policy, GatewayTDX: &TDXVerifyResult{}}
				if allow {
					in.AllowFail = []string{FactorComponentRecognition}
					in.GatewayTDX = nil
					in.GatewaySEV = &SEVVerifyResult{}
				}
				f := findFactor(t, BuildReport(in), FactorComponentRecognition)
				if f.Status != tc.want || f.Enforced == allow {
					t.Errorf("status=%v enforced=%t", f.Status, f.Enforced)
				}
				for _, part := range tc.details {
					if !strings.Contains(f.Detail, part) {
						t.Errorf("missing %s in %s", part, f.Detail)
					}
				}
			}
		})
	}
}
