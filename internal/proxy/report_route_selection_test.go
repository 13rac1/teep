package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider"
)

func reportEndpointServer(t *testing.T, prov *provider.Provider) *Server {
	t.Helper()
	server := newTLSBindingTestServerHandle()
	server.authorizations = newAuthorizationStore(10, 2, time.Second)
	t.Cleanup(server.Close)
	server.providers = map[string]*provider.Provider{prov.Name: prov}
	return server
}

func getReport(server *Server) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	server.handleReport(rec, httptest.NewRequest(http.MethodGet, "https://proxy.test/v1/tee/report?provider=neardirect&model=model", http.NoBody))
	return rec
}

// emptyLookupAttester has no established route for any model.
type emptyLookupAttester struct{ emptyAuthorizationAttester }

func (emptyLookupAttester) LookupRoute(string) (provider.ResolvedRoute, bool) {
	return provider.ResolvedRoute{}, false
}

func TestHandleReportRouteSelection(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	key, value := testAuthorizationCandidate(t, "model")

	t.Run("established route without lookup", func(t *testing.T) {
		server := reportEndpointServer(t, &provider.Provider{Name: "neardirect", UsesTLSBinding: true,
			ReportRoute: provider.ReportRouteEstablished, Attester: emptyAuthorizationAttester{}})
		loadTestAuthorization(t, server.authorizations, key, value)
		rec := getReport(server)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no established report route") {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("established route not found", func(t *testing.T) {
		server := reportEndpointServer(t, &provider.Provider{Name: "neardirect", UsesTLSBinding: true,
			ReportRoute: provider.ReportRouteEstablished, Attester: emptyLookupAttester{}})
		loadTestAuthorization(t, server.authorizations, key, value)
		rec := getReport(server)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no established report route") {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("static route returns the cached report", func(t *testing.T) {
		server := reportEndpointServer(t, &provider.Provider{Name: "neardirect", UsesTLSBinding: true,
			ReportRoute: provider.ReportRouteStatic, StaticRoute: route, Attester: emptyAuthorizationAttester{}})
		if rec := getReport(server); rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no cached report") {
			t.Fatalf("before publication: %d %q", rec.Code, rec.Body.String())
		}
		loadTestAuthorization(t, server.authorizations, key, value)
		rec := getReport(server)
		var got attestation.VerificationReport
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Model != "model" || got.Metadata["model"] != "model" {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("content type = %q", ct)
		}
	})
	t.Run("static route that is not set", func(t *testing.T) {
		server := reportEndpointServer(t, &provider.Provider{Name: "neardirect", UsesTLSBinding: true,
			ReportRoute: provider.ReportRouteStatic, Attester: emptyAuthorizationAttester{}})
		rec := getReport(server)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "resolve report route failed") {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
	})
	t.Run("route resolution fails", func(t *testing.T) {
		server := reportEndpointServer(t, &provider.Provider{Name: "neardirect", UsesTLSBinding: true,
			Attester: emptyAuthorizationAttester{},
			ResolveRoute: func(context.Context, string) (provider.ResolvedRoute, error) {
				return provider.ResolvedRoute{}, errors.New("discovery unavailable")
			}})
		rec := getReport(server)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "resolve report route failed") {
			t.Fatalf("response %d %q", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "discovery unavailable") {
			t.Fatal("response leaks the resolution error")
		}
	})
}

func TestHandleReportLogsEncodeFailure(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	defer server.Close()
	server.providers = map[string]*provider.Provider{"venice": {Name: "venice"}}
	server.cache.Put("venice", "model", &attestation.VerificationReport{Provider: "venice", Model: "model"})
	logs := captureSlog(t, func() {
		server.handleReport(failingResponseWriter{httptest.NewRecorder()}, httptest.NewRequest(http.MethodGet, "/v1/tee/report?provider=venice&model=model", http.NoBody))
	})
	if !strings.Contains(logs, "encode response") {
		t.Fatalf("encode failure not logged:\n%s", logs)
	}
}
