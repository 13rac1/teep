package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// countingAttester counts the fetches of the attester that it holds.
type countingAttester struct {
	provider.Attester
	fetches atomic.Int32
}

func (a *countingAttester) FetchAttestation(ctx context.Context, model string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	a.fetches.Add(1)
	return a.Attester.FetchAttestation(ctx, model, nonce)
}

func postExplore(handler func(http.ResponseWriter, *http.Request), w http.ResponseWriter) {
	req := httptest.NewRequest(http.MethodPost, "/explore", strings.NewReader(`{"model":"neardirect:model"}`))
	req.Header.Set("Content-Type", "application/json")
	handler(w, req)
}

func TestExploreHandlersRefuseUnreadableBody(t *testing.T) {
	s := newTestServer(t)
	for name, handler := range map[string]func(http.ResponseWriter, *http.Request){
		"attest": s.handleExploreAttest,
		"infer":  s.handleExploreInfer,
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/explore", iotest.ErrReader(errors.New("connection reset")))
			handler(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "failed to read request body") {
				t.Fatalf("response %d %q", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestExploreAttestTLSBindingProvider(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	newProvider := func(attester provider.Attester) *provider.Provider {
		return &provider.Provider{Name: "neardirect", UsesTLSBinding: true, ReportRoute: provider.ReportRouteStatic,
			StaticRoute: route, Attester: attester}
	}

	t.Run("cached authorization returns its report", func(t *testing.T) {
		server := reportEndpointServer(t, newProvider(&mockAttester{err: errors.New("must not fetch")}))
		key, value := testAuthorizationCandidate(t, "model")
		loadTestAuthorization(t, server.authorizations, key, value)
		rec := httptest.NewRecorder()
		postExplore(server.handleExploreAttest, rec)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"model":"model"`) {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("failed attestation is not reported as a report", func(t *testing.T) {
		attester := &countingAttester{Attester: &mockAttester{err: errors.New("attestation unavailable")}}
		server := reportEndpointServer(t, newProvider(attester))
		rec := httptest.NewRecorder()
		postExplore(server.handleExploreAttest, rec)
		if rec.Code != http.StatusBadGateway || strings.TrimSpace(rec.Body.String()) != "authorization failed" {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
		if got := attester.fetches.Load(); got != 1 {
			t.Fatalf("attestation fetches = %d, want 1", got)
		}
		if got := len(server.authorizations.snapshots()); got != 0 {
			t.Fatalf("%d authorizations published after a failed attestation", got)
		}
	})
	t.Run("unresolved route", func(t *testing.T) {
		prov := newProvider(&mockAttester{})
		prov.StaticRoute = provider.ResolvedRoute{}
		server := reportEndpointServer(t, prov)
		rec := httptest.NewRecorder()
		postExplore(server.handleExploreAttest, rec)
		if rec.Code != http.StatusBadGateway || strings.TrimSpace(rec.Body.String()) != "metadata_failed" {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("encode failure is logged", func(t *testing.T) {
		server := reportEndpointServer(t, newProvider(&mockAttester{}))
		key, value := testAuthorizationCandidate(t, "model")
		loadTestAuthorization(t, server.authorizations, key, value)
		logs := captureSlog(t, func() {
			postExplore(server.handleExploreAttest, failingResponseWriter{httptest.NewRecorder()})
		})
		if !strings.Contains(logs, "encode attest response") {
			t.Fatalf("encode failure not logged:\n%s", logs)
		}
	})
}

func TestExploreInferReportsUnparsableResponse(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte("this is not JSON"))
		}))
		server := newTLSBindingTestServerHandle()
		server.authorizations = newAuthorizationStore(10, 2, time.Second)
		defer server.Close()
		route, err := provider.NewResolvedRoute(upstream.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		prov := &provider.Provider{Name: "neardirect", AuthorizationKey: provider.AuthorizationKeyNearModel, ReportRoute: provider.ReportRouteEstablished,
			UsesTLSBinding: true, StaticRoute: route, ChatPath: "/v1/chat/completions"}
		server.providers = map[string]*provider.Provider{prov.Name: prov}
		key, err := route.AuthorizationKey(prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
		report := &attestation.VerificationReport{Provider: prov.Name, Model: "model", TLSAuthority: route.Authority(),
			TLSKeyFP: hex.EncodeToString(fp[:]), Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}}}
		value, err := newAuthorization(key, report, "", false, false, testKeyPolicy(key.ProviderName()))
		if err != nil {
			t.Fatal(err)
		}
		loadTestAuthorization(t, server.authorizations, key, value)

		result := server.loopbackInfer(t.Context(), "neardirect:model", []byte(`{"model":"neardirect:model","messages":[{"role":"user","content":"hello"}]}`))
		if !strings.Contains(result.Error, "failed to parse response") || result.Response != "" || result.Model != "neardirect:model" {
			t.Fatalf("result = %+v, want the parse failure", result)
		}
	})
}
