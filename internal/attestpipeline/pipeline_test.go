package attestpipeline

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// TestVerifyTinfoilSupplyChainOfflineSkipsNetwork verifies that offline mode
// skips Sigstore network fetches (covering the previous proxy.Server drift
// where serve --offline attempted live Tinfoil Sigstore requests) and honors
// raw.TinfoilRepo.
func TestVerifyTinfoilSupplyChainOfflineSkipsNetwork(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ts.Close()

	route, err := provider.NewResolvedRoute(ts.URL, "tinfoilsh/static-fallback")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{
		Name:        "tinfoil_v3_direct",
		StaticRoute: route,
	}
	raw := &attestation.RawAttestation{
		BackendFormat: attestation.FormatTinfoil,
		TinfoilRepo:   "tinfoilsh/confidential-glm5-2",
	}

	sc := VerifyTinfoilSupplyChain(t.Context(), raw, nil, nil, prov, "glm-5-2", true, ts.Client(), tinfoil.NewSigstoreVerifier)
	if sc == nil {
		t.Fatal("expected non-nil TinfoilSupplyChainResult")
	}
	if !sc.OfflineSkipped {
		t.Fatal("expected OfflineSkipped=true when offline=true")
	}
	if sc.SigstoreErr != nil {
		t.Fatalf("offline Tinfoil supply chain returned error: %v", sc.SigstoreErr)
	}
	if hits.Load() != 0 {
		t.Fatalf("offline Tinfoil supply chain made %d network requests, want 0", hits.Load())
	}
}

// TestVerifyTinfoilSupplyChainPrefersRawRepo verifies that raw.TinfoilRepo
// overrides StaticRoute.SupplyChainRepo when populated by discovery.
func TestVerifyTinfoilSupplyChainPrefersRawRepo(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer ts.Close()

	client := ts.Client()
	client.Transport = rewriteHostTransport{base: client.Transport, host: ts.Listener.Addr().String()}

	route, err := provider.NewResolvedRoute(ts.URL, "tinfoilsh/static-fallback")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "tinfoil_v3_direct", StaticRoute: route}
	raw := &attestation.RawAttestation{
		BackendFormat: attestation.FormatTinfoil,
		TinfoilRepo:   "tinfoilsh/discovered-repo",
	}
	sc := VerifyTinfoilSupplyChain(t.Context(), raw, nil, nil, prov, "glm-5-2", false, client, tinfoil.NewSigstoreVerifier)
	if sc == nil || len(sc.Components) != 1 || sc.Components[0].Repo != "tinfoilsh/discovered-repo" {
		t.Fatalf("Components = %+v, want discovered repo", sc)
	}
}

type rewriteHostTransport struct {
	base http.RoundTripper
	host string
}

func (r rewriteHostTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.URL.Host = r.host
	return r.base.RoundTrip(clone)
}
