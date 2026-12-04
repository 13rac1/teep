package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/BurntSushi/toml"
)

func TestTrustedRouter_EnvAndDefaultAllowFail(t *testing.T) {
	t.Setenv("TEEP_CONFIG", "")
	t.Setenv("TRUSTEDROUTER_API_KEY", "sk-tr-test-key")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	p, ok := cfg.Providers["trustedrouter"]
	if !ok {
		t.Fatal("expected trustedrouter provider from TRUSTEDROUTER_API_KEY")
	}
	if p.BaseURL != "https://api.trustedrouter.com" {
		t.Errorf("BaseURL = %q, want https://api.trustedrouter.com", p.BaseURL)
	}
	if p.E2EE {
		t.Error("expected E2EE=false for trustedrouter")
	}
	if p.APIKey != "sk-tr-test-key" {
		t.Errorf("APIKey mismatch")
	}

	af := MergedAllowFail("trustedrouter", attestation.FormatGCPCS, cfg, false)
	if !slices.Contains(af, attestation.FactorTEEQuotePresent) {
		t.Error("expected tee_quote_present in TrustedRouterDefaultAllowFail")
	}
	if slices.Contains(af, attestation.FactorGWQuoteSignature) {
		t.Error("gateway_tee_quote_signature must be enforced by default")
	}
	if slices.Contains(af, attestation.FactorGWMeasurement) {
		t.Error("gateway_tee_measurement must be enforced by default")
	}
	if slices.Contains(af, attestation.FactorTLSKeyBinding) {
		t.Error("tls_key_binding must be enforced by default")
	}
}

func TestTrustedRouter_GatewayImageDigestAllowPolicy(t *testing.T) {
	digestA := "sha256:" + strings.Repeat("a1", 32)
	digestB := "sha256:" + strings.Repeat("b2", 32)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "teep.toml")
	tomlText := `
[policy]
gateway_image_digest_allow = ["` + strings.ToUpper(digestA) + `"]

[providers.trustedrouter]
base_url = "https://api.trustedrouter.com"
api_key = "sk-tr-test"

[providers.trustedrouter.policy]
gateway_image_digest_allow = ["` + digestB + `"]
`
	if err := os.WriteFile(cfgPath, []byte(tomlText), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEEP_CONFIG", cfgPath)
	t.Setenv("TRUSTEDROUTER_API_KEY", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	merged := MergedGatewayMeasurementPolicy("trustedrouter", cfg, attestation.MeasurementPolicy{})
	if !merged.HasImageDigestPolicy() {
		t.Fatal("expected ImageDigestAllow policy")
	}
	if _, ok := merged.ImageDigestAllow[digestB]; !ok {
		t.Errorf("expected per-provider digest %s to win over global, got %v", digestB, merged.ImageDigestAllow)
	}
	if _, ok := merged.ImageDigestAllow[digestA]; ok {
		t.Error("expected per-provider override to replace global digest allowlist")
	}

	// Empty gateway_image_digest_allow must fail closed.
	badPath := filepath.Join(dir, "empty.toml")
	if err := os.WriteFile(badPath, []byte("[policy]\ngateway_image_digest_allow = []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEEP_CONFIG", badPath)
	if _, err := Load(); err == nil {
		t.Fatal("expected error for empty gateway_image_digest_allow")
	}

	// Invalid digest must fail closed.
	invalidPath := filepath.Join(dir, "invalid.toml")
	if err := os.WriteFile(invalidPath, []byte("[policy]\ngateway_image_digest_allow = [\"not-a-digest\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEEP_CONFIG", invalidPath)
	if _, err := Load(); err == nil {
		t.Fatal("expected error for malformed gateway_image_digest_allow")
	}

	// UpdateConfig writes gateway_image_digest_allow and trustedrouter defaults.
	outPath := filepath.Join(dir, "updated.toml")
	if err := UpdateConfig(outPath, "trustedrouter", &ObservedMeasurements{GatewayImageDigest: digestA}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read updated config: %v", err)
	}
	var parsed updateFile
	if _, err := toml.Decode(string(data), &parsed); err != nil {
		t.Fatalf("decode updated config: %v", err)
	}
	prov, ok := parsed.Providers["trustedrouter"]
	if !ok {
		t.Fatal("updated config missing providers.trustedrouter")
	}
	if prov.BaseURL != "https://api.trustedrouter.com" || prov.APIKeyEnv != "TRUSTEDROUTER_API_KEY" {
		t.Errorf("unexpected updated defaults: %+v", prov)
	}
	if len(prov.Policy.GatewayImageDigestAllow) != 1 || prov.Policy.GatewayImageDigestAllow[0] != digestA {
		t.Errorf("updated gateway_image_digest_allow = %v, want [%s]", prov.Policy.GatewayImageDigestAllow, digestA)
	}
}
