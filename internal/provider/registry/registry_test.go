package registry

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestNew_UnknownProvider(t *testing.T) {
	cp := &config.Provider{Name: "unknown-xyz-provider"}
	_, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	t.Logf("New(unknown): err=%v", err)
	if err == nil {
		t.Error("expected error for unknown provider")
	}
	if !strings.Contains(err.Error(), "unknown provider") {
		t.Errorf("error %q should mention 'unknown provider'", err)
	}
}

func TestNew_Nanogpt(t *testing.T) {
	cp := &config.Provider{Name: "nanogpt", BaseURL: "https://nano-gpt.com", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	t.Logf("New(nanogpt): err=%v ChatPath=%s", err, p.ChatPath)
	if err != nil {
		t.Fatalf("unexpected error for nanogpt: %v", err)
	}
	if p.ChatPath != "/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /v1/chat/completions", p.ChatPath)
	}
}

func TestNew_Nanogpt_BaseURLValidationAndNormalization(t *testing.T) {
	for _, bad := range []string{
		"http://nano-gpt.com/api",
		"https://user:pass@nano-gpt.com/api",
		"https://nano-gpt.com/api?foo=bar",
		"https://nano-gpt.com/api#frag",
		"https://nano-gpt.com/api/../v1",
		"https://nano-gpt.com/api//",
	} {
		cp := &config.Provider{Name: "nanogpt", BaseURL: bad, APIKey: "test-key"}
		if _, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{}); err == nil {
			t.Errorf("New(nanogpt, %q) succeeded, want error", bad)
		}
	}

	var attestPath, modelsPath string
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/tee/attestation"):
				attestPath = r.URL.Path
				w.WriteHeader(http.StatusInternalServerError)
			case strings.HasSuffix(r.URL.Path, "/models"):
				modelsPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		cp := &config.Provider{Name: "nanogpt", BaseURL: ts.URL + "/api/", APIKey: "test-key"}
		p, err := New(cp, true, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
		if err != nil {
			t.Fatalf("New(nanogpt trailing slash): %v", err)
		}
		if p.BaseURL != ts.URL+"/api" || p.BasePathPrefix != "/api" {
			t.Fatalf("normalized BaseURL=%q BasePathPrefix=%q, want %q and /api", p.BaseURL, p.BasePathPrefix, ts.URL+"/api")
		}
		p.Attester.(interface{ SetClient(*http.Client) }).SetClient(ts.Client())
		_, _ = p.Attester.FetchAttestation(context.Background(), "TEE/model", attestation.NewNonce())
		if attestPath != "/api/v1/tee/attestation" {
			t.Errorf("attestation path = %q, want /api/v1/tee/attestation", attestPath)
		}
		if _, err := p.ModelLister.ListModels(context.Background()); err != nil {
			t.Fatalf("ListModels: %v", err)
		}
		if modelsPath != "/api/v1/models" {
			t.Errorf("models path = %q, want /api/v1/models", modelsPath)
		}
	})
}

// NanoGPT relays Chutes evidence: teep serve checks its quote with the
// Chutes REPORTDATA binding, SHA256(nonce_hex + e2e_pubkey), as teep verify
// does.
func TestNew_NanogptChutesReportData(t *testing.T) {
	cp := &config.Provider{Name: "nanogpt", BaseURL: "https://nano-gpt.com", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatalf("New(nanogpt): %v", err)
	}
	nonce := attestation.NewNonce()
	const pubKey = "bWwta2VtLXB1YmxpYy1rZXk="
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatChutes, Nonce: nonce.Hex(), SigningKey: pubKey}
	var reportData [64]byte
	sum := sha256.Sum256([]byte(nonce.Hex() + pubKey))
	copy(reportData[:32], sum[:])
	detail, err := p.ReportDataVerifier.VerifyReportData(reportData, raw, nonce)
	if err != nil {
		t.Fatalf("VerifyReportData: %v", err)
	}
	t.Logf("detail: %s", detail)
	reportData[0] ^= 1
	if _, err := p.ReportDataVerifier.VerifyReportData(reportData, raw, nonce); err == nil || errors.Is(err, multi.ErrNoVerifier) {
		t.Errorf("VerifyReportData(changed REPORTDATA) err = %v, want a binding failure", err)
	}
}

func TestNew_Phalacloud(t *testing.T) {
	cp := &config.Provider{Name: "phalacloud", BaseURL: "https://api.redpill.ai", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	t.Logf("New(phalacloud): err=%v ChatPath=%s", err, p.ChatPath)
	if err != nil {
		t.Fatalf("unexpected error for phalacloud: %v", err)
	}
	if p.ChatPath != "/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /v1/chat/completions", p.ChatPath)
	}
}

func TestNew_Phalacloud_PathSuffix(t *testing.T) {
	for _, badURL := range []string{
		"https://api.redpill.ai/v1",
		"https://api.redpill.ai/v1/",
		"https://api.redpill.ai/api",
		"https://api.redpill.ai/api/",
	} {
		cp := &config.Provider{Name: "phalacloud", BaseURL: badURL, APIKey: "test-key"}
		_, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
		t.Logf("New(phalacloud, base_url=%q): err=%v", badURL, err)
		if err == nil {
			t.Errorf("expected error when phalacloud base_url includes /v1 path suffix: %q", badURL)
		}
	}
}

func TestNew_Phalacloud_RootPathAllowed(t *testing.T) {
	cp := &config.Provider{Name: "phalacloud", BaseURL: "https://api.redpill.ai/", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	t.Logf("New(phalacloud, root slash): err=%v ChatPath=%s", err, p.ChatPath)
	if err != nil {
		t.Fatalf("unexpected error for phalacloud with root slash: %v", err)
	}
	if p.BaseURL != "https://api.redpill.ai" {
		t.Errorf("BaseURL = %q, want https://api.redpill.ai", p.BaseURL)
	}
	if p.ChatPath != "/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /v1/chat/completions", p.ChatPath)
	}

	var attestPath, modelsPath string
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/aci/attestation"):
				attestPath = r.URL.Path
				w.WriteHeader(http.StatusInternalServerError)
			case strings.HasSuffix(r.URL.Path, "/models"):
				modelsPath = r.URL.Path
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		p2, err := New(&config.Provider{Name: "phalacloud", BaseURL: ts.URL + "/", APIKey: "test-key"}, true, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
		if err != nil {
			t.Fatalf("New(phalacloud trailing slash): %v", err)
		}
		p2.Attester.(interface{ SetClient(*http.Client) }).SetClient(ts.Client())
		_, _ = p2.Attester.FetchAttestation(context.Background(), "model", attestation.NewNonce())
		if attestPath != "/v1/aci/attestation" {
			t.Errorf("attestation path = %q, want /v1/aci/attestation", attestPath)
		}
		if _, err := p2.ModelLister.ListModels(context.Background()); err != nil {
			t.Fatalf("ListModels: %v", err)
		}
		if modelsPath != "/v1/models" {
			t.Errorf("models path = %q, want /v1/models", modelsPath)
		}
	})
}

func TestNew_Venice(t *testing.T) {
	cp := &config.Provider{Name: "venice", BaseURL: "https://api.venice.ai", APIKey: "test-key", E2EE: true}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatalf("unexpected error for venice: %v", err)
	}
	t.Logf("New(venice): ChatPath=%s", p.ChatPath)
	if p.ChatPath != "/api/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /api/v1/chat/completions", p.ChatPath)
	}
	// Default Venice routes include near-v4, so e2ee=false without explicit v1 routes fails loudly.
	noE2EE := &config.Provider{Name: "venice", BaseURL: "https://api.venice.ai", APIKey: "test-key", E2EE: false}
	if _, err := New(noE2EE, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{}); err == nil {
		t.Fatal("New(venice, e2ee=false) succeeded despite default near-v4 routes")
	}
}

func TestNew_Nearcloud(t *testing.T) {
	cp := &config.Provider{Name: "nearcloud", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	t.Logf("New(nearcloud): err=%v ChatPath=%s", err, p.ChatPath)
	if err != nil {
		t.Fatalf("unexpected error for nearcloud: %v", err)
	}
	if p.ChatPath != "/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /v1/chat/completions", p.ChatPath)
	}
	if p.EmbeddingsPath != "/v1/embeddings" {
		t.Errorf("EmbeddingsPath = %q, want /v1/embeddings", p.EmbeddingsPath)
	}
	if p.RerankPath != "/v1/rerank" {
		t.Errorf("RerankPath = %q, want /v1/rerank", p.RerankPath)
	}
	if p.ScorePath != "/v1/score" {
		t.Errorf("ScorePath = %q, want /v1/score", p.ScorePath)
	}
}

func TestNew_Chutes(t *testing.T) {
	cp := &config.Provider{Name: "chutes", BaseURL: "https://api.chutes.ai", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatalf("unexpected error for chutes: %v", err)
	}
	t.Logf("New(chutes): ChatPath=%s", p.ChatPath)
	if p.ChatPath != "/v1/chat/completions" {
		t.Errorf("ChatPath = %q, want /v1/chat/completions", p.ChatPath)
	}
	if _, err := New(&config.Provider{Name: "chutes", APIKey: "test-key", BaseURL: "https://api.chutes.ai/"}, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{}); err != nil {
		t.Fatalf("New(chutes) rejected trailing-slash https origin: %v", err)
	}
	for _, bad := range []string{"http://api.chutes.ai", "https://api.chutes.ai//"} {
		if _, err := New(&config.Provider{Name: "chutes", APIKey: "test-key", BaseURL: bad}, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{}); err == nil {
			t.Fatalf("New(chutes) accepted invalid platform base_url %q", bad)
		}
	}
}

// Disabled refuses tinfoil_v3_direct with the Tinfoil message and accepts
// every other name, also the other Tinfoil provider.
func TestDisabled(t *testing.T) {
	if err := Disabled("tinfoil_v3_direct"); err == nil || err.Error() != tinfoil.DirectDisabledMessage {
		t.Errorf("Disabled(tinfoil_v3_direct) = %v, want the disabled message", err)
	}
	for _, name := range []string{"tinfoil_v3_cloud", "venice", "neardirect", "nearcloud", "nanogpt", "phalacloud", "chutes", ""} {
		if err := Disabled(name); err != nil {
			t.Errorf("Disabled(%q) = %v, want nil", name, err)
		}
	}
}

// New refuses tinfoil_v3_direct before it constructs a provider.
func TestNew_TinfoilDirectDisabled(t *testing.T) {
	cp := &config.Provider{Name: "tinfoil_v3_direct", BaseURL: "https://inference.tinfoil.sh", APIKey: "test-key"}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err == nil || err.Error() != tinfoil.DirectDisabledMessage || p != nil {
		t.Fatalf("New(tinfoil_v3_direct) = %v, %v; want nil and the disabled message", p, err)
	}
}

// validate refuses a provider without a REPORTDATA verifier and one without
// a supply-chain policy, and accepts one with both.
func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *provider.Provider
		want string
	}{
		{"no REPORTDATA verifier", &provider.Provider{SupplyChainPolicy: attestation.NoSupplyChainPolicy(), ClassifyRejection: provider.NoKeyRejection}, "ReportDataVerifier is nil"},
		{"no rejection classifier", &provider.Provider{ReportDataVerifier: venice.ReportDataVerifier{}, SupplyChainPolicy: attestation.NoSupplyChainPolicy()}, "ClassifyRejection is nil"},
		{"empty by-format key map", &provider.Provider{ReportDataVerifier: venice.ReportDataVerifier{}, SupplyChainPolicy: attestation.NoSupplyChainPolicy(), ClassifyRejection: provider.NoKeyRejection, AuthorizationKey: provider.AuthorizationKeyByFormat}, "AuthorizationKeyFormats"},
		{"no supply-chain policy", &provider.Provider{ReportDataVerifier: venice.ReportDataVerifier{}, ClassifyRejection: provider.NoKeyRejection}, "supply chain policy is nil"},
		{"all required set", &provider.Provider{ReportDataVerifier: venice.ReportDataVerifier{}, SupplyChainPolicy: attestation.NoSupplyChainPolicy(), ClassifyRejection: provider.NoKeyRejection}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validate(tc.p)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("validate = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validate = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}
