package venice_test

import (
	"encoding/hex"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/venice"
)

func TestDefaultMeasurementPolicy(t *testing.T) {
	p := venice.DefaultMeasurementPolicy()

	if len(p.MRSeamAllow) == 0 {
		t.Error("MRSeamAllow should not be empty")
	}
	for i := range 3 {
		if len(p.RTMRAllow[i]) == 0 {
			t.Errorf("RTMRAllow[%d] should not be empty", i)
		}
	}
	t.Logf("MRSeamAllow: %d entries, RTMR0: %d, RTMR1: %d, RTMR2: %d",
		len(p.MRSeamAllow), len(p.RTMRAllow[0]), len(p.RTMRAllow[1]), len(p.RTMRAllow[2]))
}

func TestSupplyChainPolicy(t *testing.T) {
	p := venice.SupplyChainPolicy()
	if p == nil {
		t.Fatal("SupplyChainPolicy should not be nil")
	}
	if len(p.Images) == 0 {
		t.Fatal("SupplyChainPolicy should have images")
	}
	t.Logf("SupplyChainPolicy: %d images", len(p.Images))
}

func TestDefaultMeasurementPolicyAcceptsDstack0515(t *testing.T) {
	mustHex48 := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 48 {
			t.Fatalf("invalid 48-byte hex %q: len=%d err=%v", s, len(b), err)
		}
		return b
	}

	tdx := &attestation.TDXVerifyResult{
		MRSeam: mustHex48("7bf063280e94fb051f5dd7b1fc59ce9aac42bb961df8d44b709c9b0ff87a7b4df648657ba6d1189589feab1d5a3c9a9d"),
		MRTD:   mustHex48("e107136c99ae1745ab299e9462927890b7b1c984d5ef53fa5830584ad4246db663fdf96563b913e9e2471906b26f7aae"),
	}
	copy(tdx.RTMRs[0][:], mustHex48("bc122d143ab768565ba5c3774ff5f03a63c89a4df7c1f5ea38d3bd173409d14f8cbdcc36d40e703cccb996a9d9687590"))
	copy(tdx.RTMRs[1][:], mustHex48("786417fa26b5d90d1289025506055e511ff09fd608f4727bb3cf159279a52af23117b6248024d0b186aceabebf6f86ec"))
	copy(tdx.RTMRs[2][:], mustHex48("41800152afda682372d33b484e357002e2b179f64b7882e0f0529ad2373ad93898a3b4d3ffb9a433f406b986d4f4f291"))

	for _, tc := range []struct {
		name     string
		register int
		want     attestation.Status
	}{
		{"GPU release", 0, attestation.Pass},
		{"different RTMR1", 1, attestation.Fail},
		{"different RTMR2", 2, attestation.Fail},
		{"gateway RTMR2", 3, attestation.Fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			quote := *tdx
			switch tc.register {
			case 1, 2:
				quote.RTMRs[tc.register][0] ^= 1
			case 3:
				copy(quote.RTMRs[2][:], mustHex48("255b32bf5ea23ac7f1d2b94926a500abb532d6f640d26dd5c07eff7011bac2f271420a433a4c0041cad889009296ffae"))
			}
			report := attestation.BuildReport(&attestation.ReportInput{
				Provider: "venice", Model: "e2ee-glm-5-3-flash", Raw: &attestation.RawAttestation{IntelQuote: "00"}, TDX: &quote, Policy: venice.DefaultMeasurementPolicy(),
			})
			statuses := map[string]attestation.Status{}
			for _, f := range report.Factors {
				statuses[f.Name] = f.Status
			}
			for name, want := range map[string]attestation.Status{attestation.FactorTEEMeasurement: attestation.Pass, attestation.FactorTEEHardwareConfig: attestation.Fail, attestation.FactorTEEBootConfig: tc.want} {
				if got, ok := statuses[name]; !ok || got != want {
					t.Errorf("%s = %v, want %v", name, got, want)
				}
			}
		})
	}
}
