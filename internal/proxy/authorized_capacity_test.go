package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/net/http2"
)

func TestAuthorizedConnectionCapacityRetainsAuthorization(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		release := make(chan struct{})
		var inference atomic.Int32
		upstream := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/hold" {
				inference.Add(1)
				return
			}
			_, _ = io.WriteString(w, "held")
			if err := http.NewResponseController(w).Flush(); err != nil {
				t.Error(err)
				return
			}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}), func(ts *httptest.Server) {
			ts.Config.TLSConfig = ts.TLS
			if err := http2.ConfigureServer(ts.Config, &http2.Server{MaxConcurrentStreams: 1}); err != nil {
				t.Fatal(err)
			}
		})
		defer close(release)
		server, input, first := authorizedFailureFixture(t, upstream, authorizedTestKey(t))
		client, err := server.pinnedClientForIdentity(input.provider.Name, first.identity)
		if err != nil {
			t.Fatal(err)
		}
		entry := server.pinnedUpstreams.entries[pinnedUpstreamKey{provider: input.provider.Name, authority: input.route.Authority()}]
		entry.transport.MaxConnsPerHost = 1
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream.URL+"/hold", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		held, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Body.Close()
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				rec := newInferenceRecorder()
				server.handleAuthorizedEndpoint(ctx, rec, input)
				if rec.Header().Get("Retry-After") != "1" {
					t.Error("missing overload backoff advice")
				}
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("status=%d; want 503", rec.Code)
				}
			})
		}
		wg.Wait()
		if ctx.Err() != nil {
			t.Fatal("capacity error waited for deadline")
		}
		value, ok := server.authorizations.acquire(input.key)
		if !ok || value.generation != first.generation {
			t.Fatal("overload changed authorization")
		}
		if inference.Load() != 0 {
			t.Fatal("overloaded requests reached upstream")
		}
	})
}

func TestLocalCapacityIsNotChutesFailover(t *testing.T) {
	if chutesRetryableError(tlsct.ErrConnectionCapacity, nil) {
		t.Fatal("local capacity permits instance failover")
	}
}

func TestHandleAuthorizedEndpoint503SetsRetryAfterAndStatus(t *testing.T) {
	t.Run("negative cache cooldown", func(t *testing.T) {
		s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{
			"venice": {Name: "venice", Routes: localRoutes(), BaseURL: "https://venice.test", APIKey: "test-key", E2EE: true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		prov := s.providers["venice"]
		route, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		s.recordAuthorizationCooldown(key, 30*time.Second)

		rec := newInferenceRecorder()
		out := s.handleAuthorizedEndpoint(t.Context(), rec, &authorizedRequest{
			provider: prov, route: route, key: key, model: "model",
			path: prov.ChatPath, endpoint: e2ee.EndpointChat, contentType: "application/json",
		})
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", rec.Code)
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
		}
		if out.status != "neg_cached" {
			t.Fatalf("out.status = %q, want neg_cached", out.status)
		}
	})

	t.Run("verification overload", func(t *testing.T) {
		attester := newHeldReportAttester(nil)
		s, prov := newReportTestServer(t, attester)
		s.authorizations.close()
		s.authorizations = newAuthorizationStore(4, 1, time.Second)
		route, key1, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		_, key2, err := resolveRequestRoute(t.Context(), prov, "test-model")
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			s.handleAuthorizedEndpoint(t.Context(), newInferenceRecorder(), &authorizedRequest{
				provider: prov, route: route, key: key1, model: "model",
				path: prov.ChatPath, endpoint: e2ee.EndpointChat, contentType: "application/json",
			})
		}()
		waitForCondition(t, "first slot occupied", func() bool {
			return attester.calls.Load() == 1
		})
		defer func() {
			close(attester.release)
			<-done
		}()

		rec := newInferenceRecorder()
		s.handleAuthorizedEndpoint(t.Context(), rec, &authorizedRequest{
			provider: prov, route: route, key: key2, model: "test-model",
			path: prov.ChatPath, endpoint: e2ee.EndpointChat, contentType: "application/json",
		})
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("overload status = %d, want 503", rec.Code)
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("overload Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
		}
	})

	t.Run("sticky E2EE failure", func(t *testing.T) {
		s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{
			"nanogpt": {Name: "nanogpt", BaseURL: "https://nano-gpt.com/api", APIKey: "test-key", E2EE: true},
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		prov := s.providers["nanogpt"]
		route, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		report := bindingReport()
		report.Provider = prov.Name
		report.Model = "model"
		loadTestAuthorization(t, s.authorizations, key, &authorization{
			key:               key,
			report:            report,
			signingKey:        "pub",
			stickyE2EEFailure: true,
		})
		s.authorizations.mu.Lock()
		s.authorizations.stickyFailed[key.EvidenceScope()] = struct{}{}
		s.authorizations.mu.Unlock()

		rec := newInferenceRecorder()
		out := s.handleAuthorizedEndpoint(t.Context(), rec, &authorizedRequest{
			provider: prov, route: route, key: key, model: "model",
			path: prov.ChatPath, endpoint: e2ee.EndpointChat, contentType: "application/json",
		})
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("sticky failure status = %d, want 503", rec.Code)
		}
		if rec.Header().Get("Retry-After") != "1" {
			t.Fatalf("sticky failure Retry-After = %q, want 1", rec.Header().Get("Retry-After"))
		}
		if out.status != "e2ee_recovery_pending" {
			t.Fatalf("out.status = %q, want e2ee_recovery_pending", out.status)
		}
	})
}
