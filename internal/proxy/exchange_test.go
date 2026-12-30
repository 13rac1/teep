package proxy

import (
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestExchangeDashboardConcurrent(t *testing.T) {
	s := newTestServer(t)
	const factor = attestation.FactorE2EEUsable
	a := &s.stats.getModelStats("router", "a").exchange
	b := &s.stats.getModelStats("router", "b").exchange
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() { a.record(factor, true, true) })
		wg.Go(func() { a.record(factor, false, false) })
		wg.Go(func() { b.record(factor, false, true) })
		wg.Go(func() { _ = s.buildDashboardData() })
	}
	wg.Wait()
	models := s.buildDashboardData().Models
	a.record(factor, false, true)
	if got := models["router/a"].ExchangeChecks[factor]; got != (exchangeCounts{Passed: 20, AllowedFailures: 20}) {
		t.Errorf("model a checks = %+v", got)
	}
	if got := models["router/b"].ExchangeChecks[factor]; got != (exchangeCounts{EnforcedFailures: 20}) {
		t.Errorf("model b checks = %+v", got)
	}
}

func TestExchangeExploreFailureAfterSuccess(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		good, bad := &publicationUpstream{decrypt: true}, &publicationUpstream{}
		origin := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(good.modelKeys()) == 0 {
				good.ServeHTTP(w, r)
				return
			}
			bad.ServeHTTP(w, r)
		})).URL
		s, _, first := veniceStoreServer(t, origin, attestation.FormatDstack, false)
		logs := captureAuthorizationDiagnostics(t, s.authorizations)
		const factor = attestation.FactorE2EEUsable
		body := []byte(`{"model":"venice:model","messages":[{"role":"user","content":"private-marker"}]}`)
		if resp := s.loopbackInfer(t.Context(), "venice:model", body); !resp.E2EE || resp.Response != "hello" {
			t.Fatal("first reply did not confirm encryption")
		}
		if resp := s.loopbackInfer(t.Context(), "venice:model", body); resp.Error == "" || resp.Response != "" {
			t.Fatal("plaintext reply was not refused")
		}
		if s.authorizations.has(first.key) || len(good.modelKeys()) != 1 || len(bad.modelKeys()) != 1 {
			t.Fatal("expected eviction after two requests")
		}
		if got := s.buildDashboardData().Models["venice/model@"+first.key.Authority()].ExchangeChecks[factor]; got != (exchangeCounts{Passed: 1, AllowedFailures: 1}) {
			t.Errorf("checks after eviction = %+v", got)
		}
		if !strings.Contains(logs.String(), "factor=e2ee_usable enforced=false") || strings.Contains(logs.String(), "private-marker") {
			t.Error("missing or unsafe factor warning")
		}
	})
}
