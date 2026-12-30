package proxy_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/proxy"
)

// skipPhalaCloudIntegration skips the test if PHALA_API_KEY is unset or if
// running under go test -short.
func skipPhalaCloudIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("PHALA_API_KEY") == "" {
		t.Skip("PHALA_API_KEY not set")
	}
}

// phalaCloudIntegrationModel returns the Phala Cloud model to use, defaulting
// to a canonical ACI model if PHALA_MODEL is unset.
func phalaCloudIntegrationModel() string {
	if m := os.Getenv("PHALA_MODEL"); m != "" {
		if strings.HasPrefix(m, "phalacloud:") {
			return m
		}
		return "phalacloud:" + m
	}
	return "phalacloud:qwen/qwen4-35b-a3b"
}

func TestPhalaCloudIntegrationModel_PrefixHandling(t *testing.T) {
	t.Setenv("PHALA_MODEL", "phala/gemma-3-27b-it")
	if got, want := phalaCloudIntegrationModel(), "phalacloud:phala/gemma-3-27b-it"; got != want {
		t.Fatalf("phalaCloudIntegrationModel() = %q, want %q", got, want)
	}

	t.Setenv("PHALA_MODEL", "phalacloud:phala/gemma-3-27b-it")
	if got, want := phalaCloudIntegrationModel(), "phalacloud:phala/gemma-3-27b-it"; got != want {
		t.Fatalf("phalaCloudIntegrationModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the phalacloud: prefix must still be prefixed.
	t.Setenv("PHALA_MODEL", "other:model-id")
	if got, want := phalaCloudIntegrationModel(), "phalacloud:other:model-id"; got != want {
		t.Fatalf("phalaCloudIntegrationModel() = %q, want %q", got, want)
	}
}

func integrationPhalaCloudConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr: "127.0.0.1:0",
		Providers: map[string]*config.Provider{
			"phalacloud": {
				Name:    "phalacloud",
				BaseURL: "https://tee.redpill.ai",
				APIKey:  os.Getenv("PHALA_API_KEY"),
				E2EE:    true,
			},
		},
	}
}

func TestIntegration_PhalaCloud(t *testing.T) {
	skipPhalaCloudIntegration(t)
	model := phalaCloudIntegrationModel()
	_, upstream, _ := strings.Cut(model, ":")
	for _, tc := range []struct {
		name   string
		stream bool
	}{{"NonStream", false}, {"Streaming", true}} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newProxyServer(t, integrationPhalaCloudConfig(t))
			ctx, cancel := context.WithTimeout(t.Context(), integrationRequestTimeout(t))
			defer cancel()
			_, report, err := integrationChatAndReport(ctx, t, integrationClient, srv.URL, model, chatBodyForIntegration(model, tc.stream), tc.stream, noTools)
			if err != nil {
				t.Fatal(err)
			}
			if err := checkPhalaReport(report, upstream); err != nil {
				t.Fatal(err)
			}
			counts := srv.Config.Handler.(*proxy.Server).ExchangeCounts("phalacloud/" + upstream + "@tee.redpill.ai")
			for _, factor := range []string{attestation.FactorE2EEUsable, attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
				c := counts[factor]
				if c.Passed+c.AllowedFailures != 1 || c.EnforcedFailures != 0 || (factor != attestation.FactorACIRequestTransformationVerified && c.Passed != 1) {
					t.Fatalf("missing or failed exchange check %s: %+v", factor, c)
				}
				if c.AllowedFailures != 0 {
					t.Logf("allowed failure: %s", factor)
				}
			}
			logReportScore(t, report)
		})
	}
}

func checkPhalaReport(report *attestation.VerificationReport, upstream string) error {
	if report.Provider != "phalacloud" || report.Model != upstream || report.Blocked() {
		return errors.New("unexpected or blocked Phala report")
	}
	// The derivation check applies only to canonical v2.1. A v2
	// response cannot establish coverage for these tests.
	if f, ok := findFactor(report.Factors, attestation.FactorACIX25519Derivation); !ok || (f.Status != attestation.Fail && f.Status != attestation.Pass) {
		return errors.New("missing v2.1 derivation result")
	}
	for _, name := range []string{
		"gateway_tee_quote_present", "gateway_tee_quote_structure", "gateway_tee_cert_chain",
		"gateway_tee_quote_signature", "gateway_tee_debug_disabled", "gateway_tee_reportdata_binding",
		"aci_key_custody", "aci_keyset_binding", "aci_session_verified", "e2ee_usable",
	} {
		f, ok := findFactor(report.Factors, name)
		if !ok || f.Status != attestation.Pass {
			return fmt.Errorf("missing pass for %s", name)
		}
	}
	return nil
}

func TestPhalaReportExpectations(t *testing.T) {
	report := &attestation.VerificationReport{Provider: "phalacloud", Model: "model"}
	for _, name := range []string{
		"gateway_tee_quote_present", "gateway_tee_quote_structure", "gateway_tee_cert_chain",
		"gateway_tee_quote_signature", "gateway_tee_debug_disabled", "gateway_tee_reportdata_binding",
		"aci_key_custody", "aci_keyset_binding", "aci_session_verified", "e2ee_usable",
	} {
		report.Factors = append(report.Factors, attestation.FactorResult{Name: name, Status: attestation.Pass})
	}
	if checkPhalaReport(report, "model") == nil {
		t.Fatal("accepted missing suite evidence")
	}
	report.Factors = append(report.Factors, attestation.FactorResult{Name: attestation.FactorACIX25519Derivation, Status: attestation.Fail})
	if err := checkPhalaReport(report, "model"); err != nil {
		t.Fatal(err)
	}
	if checkPhalaReport(report, "other") == nil {
		t.Fatal("accepted another model")
	}
	for i := range report.Factors {
		f := &report.Factors[i]
		before := f.Status
		f.Status = attestation.NotApplicable
		if checkPhalaReport(report, "model") == nil {
			t.Fatalf("accepted unavailable %s", f.Name)
		}
		f.Status = before
	}
	report.Factors[len(report.Factors)-1].Enforced = true
	if checkPhalaReport(report, "model") == nil {
		t.Fatal("accepted enforced failure")
	}
}
