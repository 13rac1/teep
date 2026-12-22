package proxy

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
)

// failingRoundTripper refuses every request without a network connection.
type failingRoundTripper struct{ err error }

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func TestVerifyTinfoilSupplyChainWithoutRepo(t *testing.T) {
	s := &Server{cfg: &config.Config{}}
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil}
	prov := &provider.Provider{Name: "tinfoil_v3_cloud"}
	result, elapsed := s.verifyTinfoilSupplyChain(t.Context(), raw, nil, nil, prov, "some-model")
	if result == nil || result.SigstoreErr == nil || !strings.Contains(result.SigstoreErr.Error(), `no Tinfoil Sigstore repo for model "some-model"`) {
		t.Fatalf("result = %+v, want the missing repo error", result)
	}
	if elapsed != 0 || result.SigstoreVerified || len(result.Components) != 0 {
		t.Fatalf("verified without a repo: %+v after %v", result, elapsed)
	}
}

func TestVerifyTinfoilSupplyChainSigstoreUnavailable(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://inference.tinfoil.sh", "tinfoilsh/confidential-model-router")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "tinfoil_v3_cloud", StaticRoute: route}
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil}
	newServer := func() *Server {
		return &Server{cfg: &config.Config{}, attestClient: &http.Client{Transport: failingRoundTripper{errors.New("release host unreachable")}}}
	}

	t.Run("SEV binding detail", func(t *testing.T) {
		sev := &attestation.SEVVerifyResult{ReportDataBindingDetail: "v3: gpu_bound=true nvswitch_bound=false"}
		result, _ := newServer().verifyTinfoilSupplyChain(t.Context(), raw, nil, sev, prov, "model")
		if !result.GPUHashBound || result.NVSwitchHashBound || !result.NVSwitchExpected {
			t.Fatalf("binding flags = gpu %v switch %v expected %v", result.GPUHashBound, result.NVSwitchHashBound, result.NVSwitchExpected)
		}
		if result.SigstoreVerified || result.SigstoreErr == nil || !strings.Contains(result.SigstoreErr.Error(), "release host unreachable") {
			t.Fatalf("sigstore = %v, %v; want the fetch failure", result.SigstoreVerified, result.SigstoreErr)
		}
		if len(result.Components) != 1 || result.Components[0].Repo != route.SupplyChainRepo() || result.Components[0].SigstoreErr == nil {
			t.Fatalf("components = %+v, want the failed router repo", result.Components)
		}
		if result.CodeMatch || result.CodeMatchErr != nil || result.HWMatchErr != nil {
			t.Fatalf("code or hardware measurements compared after a Sigstore failure: %+v", result)
		}
	})
	t.Run("TDX binding detail wins over SEV", func(t *testing.T) {
		tdx := &attestation.TDXVerifyResult{ReportDataBindingDetail: "nvswitch_bound=true"}
		sev := &attestation.SEVVerifyResult{ReportDataBindingDetail: "gpu_bound=true"}
		result, _ := newServer().verifyTinfoilSupplyChain(t.Context(), raw, tdx, sev, prov, "model")
		if result.GPUHashBound || !result.NVSwitchHashBound {
			t.Fatalf("binding flags = gpu %v switch %v; want those of the TDX detail", result.GPUHashBound, result.NVSwitchHashBound)
		}
	})
	t.Run("TDX policy failure is reported", func(t *testing.T) {
		result, _ := newServer().verifyTinfoilSupplyChain(t.Context(), raw, &attestation.TDXVerifyResult{}, nil, prov, "model")
		if result.TDXPolicyErr == nil || !strings.Contains(result.TDXPolicyDetail, "Tinfoil TDX policy checks failed") {
			t.Fatalf("policy = %v %q, want a failure", result.TDXPolicyErr, result.TDXPolicyDetail)
		}
	})
	t.Run("unparsed TDX result skips the policy", func(t *testing.T) {
		tdx := &attestation.TDXVerifyResult{ParseErr: errors.New("bad quote")}
		result, _ := newServer().verifyTinfoilSupplyChain(t.Context(), raw, tdx, nil, prov, "model")
		if result.TDXPolicyErr != nil || result.TDXPolicyDetail != "" {
			t.Fatalf("policy ran on an unparsed quote: %v %q", result.TDXPolicyErr, result.TDXPolicyDetail)
		}
	})
}
