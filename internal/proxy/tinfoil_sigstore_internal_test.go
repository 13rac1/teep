package proxy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/attestpipeline"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

type sigstoreTestTransport struct {
	base http.RoundTripper
	host string
}

func (s sigstoreTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	local := req.Clone(req.Context())
	local.URL.Host = s.host
	return s.base.RoundTrip(local)
}

func TestTinfoilSigstoreHTTPDiagnostics(t *testing.T) {
	const marker = "untrusted-proxy-error"
	paths := []string{"/releases/latest", "/releases/download/v1/tinfoil.hash", "/attestations/sha256:"}
	for failAt, path := range paths {
		t.Run(path, func(t *testing.T) {
			var calls atomic.Int32
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				index := int(calls.Add(1)) - 1
				if index > failAt || !strings.Contains(r.URL.Path, paths[index]) {
					t.Error("unexpected Sigstore request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if index == failAt {
					http.Error(w, marker, http.StatusServiceUnavailable)
					return
				}
				if index == 0 {
					io.WriteString(w, `{"tag_name":"v1"}`)
				} else {
					io.WriteString(w, strings.Repeat("a", 64))
				}
			}))
			defer ts.Close()
			route, err := provider.NewResolvedRoute(ts.URL, "tinfoilsh/test")
			if err != nil {
				t.Fatal(err)
			}
			client := ts.Client()
			client.Transport = sigstoreTestTransport{base: client.Transport, host: ts.Listener.Addr().String()}
			raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil}
			var sc *attestation.TinfoilSupplyChainResult
			logs := captureSlogWithLevel(t, slog.LevelWarn, func() {
				sc = attestpipeline.VerifyTinfoilSupplyChain(t.Context(), raw, nil, nil, &provider.Provider{StaticRoute: route}, "test", false, client, nil)
			})
			if int(calls.Load()) != failAt+1 || sc == nil || sc.SigstoreErr == nil || sc.SigstoreVerified {
				t.Fatal("verification did not stop at the failed request")
			}
			check := func(label, text string) {
				t.Helper()
				if !strings.Contains(text, "HTTP 503") || strings.Contains(text, marker) || strings.Contains(text, "Service Unavailable") {
					t.Errorf("%s must retain only the numeric HTTP status from the response", label)
				}
			}
			check("error", sc.SigstoreErr.Error())
			check("warning", logs)
			report := attestation.BuildReport(&attestation.ReportInput{Raw: raw, TinfoilSC: sc, Inapplicable: tinfoil.InapplicableFactors()})
			seen := 0
			for _, f := range report.Factors {
				if f.Name == attestation.FactorSigstoreCode || f.Name == attestation.FactorBuildTransparency {
					seen++
					if f.Status != attestation.Fail {
						t.Errorf("%s must fail", f.Name)
					}
					check(f.Name, f.Detail)
				}
			}
			if seen != 2 {
				t.Error("missing Sigstore or transparency finding")
			}
		})
	}
}

// TestServeOfflineSkipsTinfoilSigstore verifies that teep serve in --offline
// mode does not make outbound Sigstore requests when verifying a Tinfoil
// attestation through the server pipeline.
func TestServeOfflineSkipsTinfoilSigstore(t *testing.T) {
	var calls atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()
	route, err := provider.NewResolvedRoute(ts.URL, "tinfoilsh/test")
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Transport = sigstoreTestTransport{base: client.Transport, host: ts.Listener.Addr().String()}
	s := newMinimalServer()
	s.cfg = &config.Config{Offline: true}
	s.attestClient = client
	prov := &provider.Provider{
		Name:              "tinfoil_v3_cloud",
		StaticRoute:       route,
		SupplyChainPolicy: attestation.NoSupplyChainPolicy(),
		Inapplicable:      tinfoil.InapplicableFactors(),
	}
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil}
	res, err := s.pipeline().Verify(t.Context(), &attestpipeline.InstanceRequest{
		Provider: prov,
		Model:    "test",
		Raw:      raw,
		Nonce:    attestation.NewNonce(),
	})
	if err != nil {
		t.Fatalf("pipeline().Verify: %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("offline serve made %d outbound Sigstore requests, want 0", calls.Load())
	}
	if res.Report == nil {
		t.Fatal("expected non-nil report")
	}
}
