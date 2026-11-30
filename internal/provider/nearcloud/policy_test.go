package nearcloud_test

import (
	"encoding/hex"
	"slices"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/nearcloud"
)

func TestDefaultMeasurementPolicy(t *testing.T) {
	p := nearcloud.DefaultMeasurementPolicy()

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

	report := attestation.BuildReport(&attestation.ReportInput{
		Provider: "nearcloud",
		Model:    "z-ai/glm-5.3-flash",
		Raw:      &attestation.RawAttestation{IntelQuote: "00"},
		TDX:      tdx,
		Policy:   nearcloud.DefaultMeasurementPolicy(),
	})

	factors := make(map[string]attestation.FactorResult, len(report.Factors))
	for _, f := range report.Factors {
		factors[f.Name] = f
	}
	for _, name := range []string{"tee_measurement", "tee_hardware_config", "tee_boot_config"} {
		f, ok := factors[name]
		if !ok {
			t.Fatalf("missing factor %q in report", name)
		}
		if f.Status != attestation.Pass {
			t.Errorf("factor %q = %v (%s), want Pass", name, f.Status, f.Detail)
		}
	}
}

func TestDefaultGatewayMeasurementPolicy(t *testing.T) {
	p := nearcloud.DefaultGatewayMeasurementPolicy()

	if len(p.MRSeamAllow) == 0 {
		t.Error("gateway MRSeamAllow should not be empty")
	}
	for i := range 3 {
		if len(p.RTMRAllow[i]) == 0 {
			t.Errorf("gateway RTMRAllow[%d] should not be empty", i)
		}
	}
}

func TestDefaultGatewayMeasurementPolicyAcceptsDstack0512(t *testing.T) {
	mustHex48 := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 48 {
			t.Fatalf("invalid 48-byte hex %q: len=%d err=%v", s, len(b), err)
		}
		return b
	}

	gwTDX := &attestation.TDXVerifyResult{
		MRSeam: mustHex48("2d2de102461684f14c8d0984a09d895e3e9e15944ce020a03b977e1f114d5e1ed32ef666a47fd19a5851b3800eda3afa"),
		MRTD:   mustHex48("7fe60787222bd394cb516abca2435f22f035ab2cc9c0a4b4b3b148e46297f3d931a237b72f359052c6e657d8c1409173"),
	}
	copy(gwTDX.RTMRs[0][:], mustHex48("d090162bff4b1d1dc74dc59dc548838efc4b811b173da8536efa8e2a9c045da70ee092301293ad90afebee448bcd0211"))
	copy(gwTDX.RTMRs[1][:], mustHex48("4ae609807c765916a31d724786ed74bcb97e168a9d937b04936aeef2015c907eba5ac352c6bcd749c246fd62ffb659ec"))
	copy(gwTDX.RTMRs[2][:], mustHex48("764489f277a8540189761e72b4238ba36d4d647e11bd958d8ab5522af2a4867b0ff63e06b0c4967f1857236244040a5d"))

	report := attestation.BuildReport(&attestation.ReportInput{
		Provider: "nearcloud",
		Model:    "z-ai/glm-5.3-flash",
		Raw: &attestation.RawAttestation{
			IntelQuote:        "00",
			GatewayIntelQuote: "00",
		},
		GatewayTDX:    gwTDX,
		GatewayPolicy: nearcloud.DefaultGatewayMeasurementPolicy(),
	})

	factors := make(map[string]attestation.FactorResult, len(report.Factors))
	for _, f := range report.Factors {
		factors[f.Name] = f
	}
	for _, name := range []string{"gateway_tee_measurement", "gateway_tee_hardware_config", "gateway_tee_boot_config"} {
		f, ok := factors[name]
		if !ok {
			t.Fatalf("missing factor %q in report", name)
		}
		if f.Status != attestation.Pass {
			t.Errorf("factor %q = %v (%s), want Pass", name, f.Status, f.Detail)
		}
	}
}

func TestSupplyChainPolicy(t *testing.T) {
	p := nearcloud.SupplyChainPolicy()
	if p == nil {
		t.Fatal("SupplyChainPolicy should not be nil")
	}
	if len(p.Images) == 0 {
		t.Fatal("SupplyChainPolicy should have images")
	}

	// nearcloud has gateway-tier images.
	hasGateway := false
	for _, img := range p.Images {
		if img.GatewayTier {
			hasGateway = true
			break
		}
	}
	if !hasGateway {
		t.Error("nearcloud SupplyChainPolicy should include gateway-tier images")
	}
	t.Logf("SupplyChainPolicy: %d images", len(p.Images))
}

func TestSupplyChainPolicyTrustsOpenTelemetrySigner(t *testing.T) {
	p := nearcloud.SupplyChainPolicy()
	img := p.Lookup("otel/opentelemetry-collector-contrib")
	if img == nil {
		t.Fatal("OpenTelemetry collector component missing from policy")
	}
	if !img.ModelTier || !img.GatewayTier {
		t.Fatalf("OpenTelemetry component tiers: model=%v gateway=%v, want both", img.ModelTier, img.GatewayTier)
	}
	if img.Provenance != attestation.FulcioSigned {
		t.Fatalf("OpenTelemetry provenance = %v, want FulcioSigned", img.Provenance)
	}
	if img.WorkflowPattern == "" {
		t.Fatal("OpenTelemetry workflow pattern must be set")
	}
	const wantFingerprint = "a8bd282038915eaf2ca9ac7d4cc2605ce6e7ae8aed5b19b06370e285f8a9d72e"
	if img.KeyFingerprint != wantFingerprint {
		t.Fatalf("OpenTelemetry key fingerprint = %q, want %q", img.KeyFingerprint, wantFingerprint)
	}
	if !p.TrustedProviderSigner(img) {
		t.Fatal("OpenTelemetry signer should be trusted provider-wide")
	}
}

func TestSupplyChainPolicyTrustsAlpineSigner(t *testing.T) {
	p := nearcloud.SupplyChainPolicy()
	img := p.Lookup("alpine")
	if img == nil {
		t.Fatal("alpine component missing from policy")
	}
	if img.ModelTier || !img.GatewayTier {
		t.Fatalf("alpine component tiers: model=%v gateway=%v, want gateway only", img.ModelTier, img.GatewayTier)
	}
	if img.Provenance != attestation.FulcioSigned {
		t.Fatalf("alpine provenance = %v, want FulcioSigned", img.Provenance)
	}
	for _, wantIdentity := range []string{
		"https://github.com/docker/github-builder-experimental/.github/workflows/bake.yml@refs/heads/build-distributed",
		"https://github.com/crazy-max/docker-github-builder/.github/workflows/bake.yml@refs/heads/main",
	} {
		if !slices.Contains(img.OIDCIdentities, wantIdentity) {
			t.Fatalf("alpine OIDC identities = %v, missing %q", img.OIDCIdentities, wantIdentity)
		}
	}
	if !p.TrustedProviderSigner(img) {
		t.Fatal("alpine signer should be trusted provider-wide")
	}
}
