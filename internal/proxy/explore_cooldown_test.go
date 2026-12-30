package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestExploreReportCooldown(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		var calls atomic.Int32
		started, release := make(chan struct{}), make(chan struct{})
		ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/api/v1/tee/attestation" {
				t.Error("unexpected upstream request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if calls.Add(1) == 1 {
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				w.Header().Set("Retry-After", "45")
			} else {
				w.Header().Set("Retry-After", "52")
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		cp := &config.Provider{Name: "venice", BaseURL: ts.URL, APIKey: "test", E2EE: false, Routes: []config.VeniceRoute{{Model: "model", Upstream: "test/model", Format: attestation.FormatDstack, Protocol: "v1"}}}
		s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{cp.Name: cp}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		explore := func() int {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:model"}`))
			rec := httptest.NewRecorder()
			s.handleExploreAttest(rec, req)
			return rec.Code
		}
		_, key, err := resolveRequestRoute(t.Context(), s.providers[cp.Name], "model")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan int, 1)
		go func() { done <- explore() }()
		select {
		case <-started:
		case status := <-done:
			t.Fatalf("Explore ended before fetch, status %d", status)
		}
		chatDone := make(chan int, 1)
		go func() {
			code, confirmed := veniceStoreChat(t.Context(), s, false)
			if confirmed {
				t.Error("unexpected confirmation on failed attestation")
			}
			chatDone <- code
		}()
		waitForCondition(t, "chat coalesced on shared verification", func() bool {
			return s.stats.cacheMisses.Load() >= 2
		})
		close(release)
		status := <-done
		code := <-chatDone
		first, ok := s.negCache.ActiveInfo(cp.Name, key.EvidenceScope().SingleflightKey())
		if status != http.StatusBadGateway || code != http.StatusBadGateway || !ok || first.TTL != 45*time.Second {
			t.Fatalf("Explore %d, chat %d, cooldown %+v", status, code, first)
		}
		if calls.Load() != 1 {
			t.Errorf("upstream attestation calls = %d, want 1 (coalesced)", calls.Load())
		}
		if status := explore(); status != http.StatusServiceUnavailable || calls.Load() != 1 {
			t.Errorf("Explore during cooldown: status %d, calls %d", status, calls.Load())
		}
		current, ok := s.negCache.ActiveInfo(cp.Name, key.EvidenceScope().SingleflightKey())
		if !ok || current.TTL != first.TTL || !current.RecordedAt.Equal(first.RecordedAt) {
			t.Fatal("cooldown changed on subsequent hit")
		}
		if s.authorizations.has(key) {
			t.Fatal("Explore published an authorization after failure")
		}
	})
}

func TestExploreAttestCoalescesConcurrentFanout(t *testing.T) {
	attester := newHeldReportAttester(nil)
	s, prov := newReportTestServer(t, attester)
	bindTestEvidence(s, prov)
	prov.E2EE = false

	const callers = 16
	type resp struct {
		code   int
		report attestation.VerificationReport
	}
	results := make(chan resp, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:model"}`))
			rec := httptest.NewRecorder()
			s.handleExploreAttest(rec, req)
			var r attestation.VerificationReport
			if rec.Code == http.StatusOK {
				if err := json.NewDecoder(rec.Body).Decode(&r); err != nil {
					t.Errorf("decode report: %v", err)
				}
			}
			results <- resp{code: rec.Code, report: r}
		})
	}
	waitForCondition(t, "single shared verification started", func() bool {
		return attester.calls.Load() == 1
	})
	close(attester.release)
	wg.Wait()
	close(results)

	if got := attester.calls.Load(); got != 1 {
		t.Fatalf("attestation fetches = %d, want 1", got)
	}
	for res := range results {
		if res.code != http.StatusOK || res.report.Provider != "venice" || res.report.Model != "model" {
			t.Errorf("unexpected response: status=%d provider=%q model=%q", res.code, res.report.Provider, res.report.Model)
		}
	}
}

func TestExploreAttestPreserves503AndRetryAfter(t *testing.T) {
	t.Run("negative_cache_cooldown", func(t *testing.T) {
		attester := &capacityAttester{}
		s, prov := newReportTestServer(t, attester)
		_, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		s.recordAuthorizationCooldown(key, 30*time.Second)

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:model"}`))
		rec := httptest.NewRecorder()
		s.handleExploreAttest(rec, req)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("cooldown status=%d Retry-After=%q, want 503 with Retry-After=1", rec.Code, rec.Header().Get("Retry-After"))
		}
		if attester.calls.Load() != 0 {
			t.Errorf("attester calls = %d during cooldown, want 0", attester.calls.Load())
		}
	})

	t.Run("verification_overload", func(t *testing.T) {
		attester := newHeldReportAttester(nil)
		s, _ := newReportTestServer(t, attester)
		s.authorizations.close()
		s.authorizations = newAuthorizationStore(4, 1, time.Second)

		// Occupy the sole verification admission slot with an in-flight model.
		inFlightDone := make(chan struct{})
		go func() {
			defer close(inFlightDone)
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:test-model"}`))
			s.handleExploreAttest(httptest.NewRecorder(), req)
		}()
		waitForCondition(t, "first slot occupied", func() bool {
			return attester.calls.Load() == 1
		})

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:model"}`))
		rec := httptest.NewRecorder()
		s.handleExploreAttest(rec, req)
		close(attester.release)
		<-inFlightDone

		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("overload status=%d Retry-After=%q, want 503 with Retry-After=1", rec.Code, rec.Header().Get("Retry-After"))
		}
	})

	t.Run("connection_capacity", func(t *testing.T) {
		attester := &capacityAttester{}
		attester.exhausted.Store(true)
		s, prov := newReportTestServer(t, attester)
		_, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}

		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"venice:model"}`))
		rec := httptest.NewRecorder()
		s.handleExploreAttest(rec, req)
		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("capacity status=%d Retry-After=%q, want 503 with Retry-After=1", rec.Code, rec.Header().Get("Retry-After"))
		}
		if _, blocked := s.negCache.ActiveInfo(key.ProviderName(), key.EvidenceScope().SingleflightKey()); blocked {
			t.Fatal("socket capacity failure recorded negative-cache cooldown")
		}
	})
}
