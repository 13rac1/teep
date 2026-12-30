package proxy

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// A Phala Cloud response with a 2xx status other than 200 is refused also
// without E2EE: teep checks its keyset digest and receipt only for 200.
func TestRefusesUncheckedSuccess(t *testing.T) {
	for _, tc := range []struct {
		name   string
		p      provider.Provider
		status int
		want   bool
	}{
		{"phalacloud without E2EE, 201", provider.Provider{Name: "phalacloud", ACISessions: true, AuthorizationKey: provider.AuthorizationKeyACIv2}, http.StatusCreated, true},
		{"phalacloud with E2EE, 203", provider.Provider{Name: "phalacloud", ACISessions: true, AuthorizationKey: provider.AuthorizationKeyACIv2, E2EE: true}, http.StatusNonAuthoritativeInfo, true},
		{"phalacloud, 200", provider.Provider{Name: "phalacloud", ACISessions: true, AuthorizationKey: provider.AuthorizationKeyACIv2}, http.StatusOK, false},
		{"phalacloud, 500", provider.Provider{Name: "phalacloud", ACISessions: true, AuthorizationKey: provider.AuthorizationKeyACIv2}, http.StatusInternalServerError, false},
		{"other E2EE provider, 204", provider.Provider{Name: "venice", E2EE: true}, http.StatusNoContent, true},
		{"other provider without E2EE, 201", provider.Provider{Name: "neardirect", AuthorizationKey: provider.AuthorizationKeyNearModel, ReportRoute: provider.ReportRouteEstablished}, http.StatusCreated, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := refusesUncheckedSuccess(&tc.p, tc.status); got != tc.want {
				t.Errorf("refusesUncheckedSuccess = %v, want %v", got, tc.want)
			}
		})
	}
}

// uncheckedPlaintext is the content an upstream sends in plaintext with a
// 2xx status other than 200. It must never reach the client of an E2EE
// request.
const uncheckedPlaintext = "PLAINTEXT-FROM-UPSTREAM"

// uncheckedSuccessUpstream answers every request with status and a plaintext
// body in the shape of a normal answer: an SSE stream when the request asks
// for one, otherwise a chat completion.
func uncheckedSuccessUpstream(status int, requests *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if strings.Contains(string(body), `"stream":true`) || strings.Contains(r.Header.Get("Accept"), "event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(status)
			_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}]}\n\ndata: [DONE]\n\n", uncheckedPlaintext)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`, uncheckedPlaintext)
	})
}

// A TLS-binding provider with E2EE refuses a 2xx response other than 200
// before anything is relayed, ends the authorization generation with a
// failure cooldown, and does not send the request again.
func TestAuthorizedRefusesUncheckedSuccess(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, name := range []string{"tinfoil_v3_cloud", "nearcloud", "neardirect"} {
			for _, status := range []int{http.StatusCreated, http.StatusNonAuthoritativeInfo, http.StatusPartialContent} {
				for _, stream := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%d/stream=%v", name, status, stream), func(t *testing.T) {
						var requests atomic.Int32
						upstream, fp := newTLSBindingTestServerWithHandler(t, authority, uncheckedSuccessUpstream(status, &requests))
						var server *Server
						var input *authorizedRequest
						if name == "tinfoil_v3_cloud" {
							server, input, _ = authorizedFailureFixture(t, upstream, authorizedTestKey(t))
						} else {
							server, input, _ = nearCompletionAuthorization(t, name, upstream.URL, fp)
						}
						request := *input
						request.stream = stream
						rec := newInferenceRecorder()
						out := server.handleAuthorizedEndpoint(t.Context(), rec, &request)
						if strings.Contains(rec.Body.String(), uncheckedPlaintext) {
							t.Fatalf("plaintext reached the client: %q", rec.Body.String())
						}
						if rec.Code == status || out.status == "ok" {
							t.Errorf("client status=%d outcome=%q; want the request refused", rec.Code, out.status)
						}
						if _, ok := server.authorizations.acquire(input.key); ok {
							t.Error("the authorization generation was not ended")
						}
						if !server.negCache.IsBlocked(input.key.ProviderName(), input.key.EvidenceScope().SingleflightKey()) {
							t.Error("no failure cooldown was recorded")
						}
						if requests.Load() != 1 {
							t.Errorf("upstream requests=%d, want 1", requests.Load())
						}
					})
				}
			}
		}
	})
}

// Without E2EE no response is decrypted, and a 2xx response other than 200
// is relayed as before, as an upstream failure; the authorization stays.
func TestAuthorizedUncheckedSuccessWithoutE2EE(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var requests atomic.Int32
		upstream, fp := newTLSBindingTestServerWithHandler(t, authority, uncheckedSuccessUpstream(http.StatusCreated, &requests))
		server, input, first := nearCompletionAuthorization(t, "neardirect", upstream.URL, fp)
		prov := *input.provider
		prov.E2EE = false
		input.provider = &prov
		rec := newInferenceRecorder()
		out := server.handleAuthorizedEndpoint(t.Context(), rec, input)
		if rec.Code != http.StatusCreated || !strings.Contains(rec.Body.String(), uncheckedPlaintext) || out.status == "ok" {
			t.Fatalf("client status=%d outcome=%q body=%q; want the response relayed as a failure", rec.Code, out.status, rec.Body.String())
		}
		if current, ok := server.authorizations.acquire(input.key); !ok || current.generation != first.generation {
			t.Error("the authorization changed")
		}
	})
}

// An unpinned provider with StickyE2EEFailure (NanoGPT) refuses a 2xx response
// other than 200 before anything is relayed, ends the authorization generation,
// records a cooldown, and records the sticky E2EE failure until re-attestation.
func TestRelayRefusesUncheckedSuccess(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, status := range []int{http.StatusCreated, http.StatusNonAuthoritativeInfo, http.StatusPartialContent} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%d/stream=%v", status, stream), func(t *testing.T) {
					var requests atomic.Int32
					s, prov := newPublicationTestServer(t, authority, keyAttester{newVeniceSigningKey(t)}, uncheckedSuccessUpstream(status, &requests))
					bindTestEvidence(s, prov)
					_, key, err := resolveRequestRoute(t.Context(), prov, "model")
					if err != nil {
						t.Fatal(err)
					}
					body := strings.Replace(publicationTestBody, `"model":"model"`, `"model":"`+prov.Name+`:model"`, 1)
					if !stream {
						body = strings.Replace(body, `"stream":true`, `"stream":false`, 1)
					}
					w := httptest.NewRecorder()
					req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					s.ServeHTTP(w, req)
					if strings.Contains(w.Body.String(), uncheckedPlaintext) {
						t.Fatalf("plaintext reached the client: %q", w.Body.String())
					}
					if w.Code != http.StatusBadGateway {
						t.Errorf("client status=%d, want 502", w.Code)
					}
					if s.authorizations.has(key) {
						t.Error("the authorization is still cached")
					}
					if !s.negCache.IsBlocked(key.ProviderName(), key.EvidenceScope().SingleflightKey()) {
						t.Error("no failure cooldown was recorded")
					}
					if !s.authorizations.hasStickyFailure(key) {
						t.Error("sticky E2EE failure was not recorded")
					}
					if requests.Load() != 1 {
						t.Errorf("upstream requests=%d, want 1", requests.Load())
					}
				})
			}
		}
	})
}

// TestStickyE2EEFailureLifecycle verifies that a StickyE2EEFailure provider
// records sticky failure on decryption failure, exposes it on the dashboard,
// ignores late failures from replaced generations, and clears the sticky flag
// upon fresh re-attestation.
func TestStickyE2EEFailureLifecycle(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		up := &publicationUpstream{decrypt: false}
		s, prov := newPublicationTestServer(t, authority, keyAttester{newVeniceSigningKey(t)}, up)
		bindTestEvidence(s, prov)
		route, key, err := resolveRequestRoute(t.Context(), prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		first, blocked, err := s.loadAuthorization(t.Context(), prov, route, key)
		if err != nil || blocked != nil {
			t.Fatalf("initial loadAuthorization: err=%v blocked=%v", err, blocked != nil)
		}

		// Plaintext response triggers decryption failure -> deletes gen 1, sets stickyFailed.
		rec := newInferenceRecorder()
		input := &authorizedRequest{
			provider: prov, route: route, key: key,
			body: []byte(publicationTestBody), model: "model", stream: true,
			path: "/v1/chat/completions", endpoint: e2ee.EndpointChat, contentType: "application/json",
		}
		out := s.handleAuthorizedEndpoint(t.Context(), rec, input)
		if out.status != "upstream_failed" || rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "event: error") {
			t.Fatalf("decrypt failure status = %q code = %d body = %q, want upstream_failed with pre-header 502", out.status, rec.Code, rec.Body.String())
		}
		if s.authorizations.has(key) || !s.authorizations.hasStickyFailure(key) {
			t.Fatal("decryption failure did not invalidate authorization and record sticky failure")
		}
		if failures := s.buildDashboardData().E2EEFailures; len(failures) != 1 || failures[0].Provider != prov.Name || failures[0].Model != "model" {
			t.Fatalf("dashboard E2EEFailures = %+v, want [%s/model]", failures, prov.Name)
		}

		// Re-attestation after cooldown clears sticky failure and publishes gen 2.
		s.SetNegativeCache(attestation.NewNegativeCache(0))
		second, blocked, err := s.loadAuthorization(t.Context(), prov, route, key)
		if err != nil || blocked != nil || second.generation == first.generation {
			t.Fatalf("re-attestation failed: err=%v blocked=%v", err, blocked != nil)
		}
		if s.authorizations.hasStickyFailure(key) {
			t.Fatal("fresh re-attestation did not clear sticky E2EE failure")
		}
		// Late rejection of gen 1 must not remove gen 2 or re-set sticky failure.
		if s.rejectResponseAuthorization(key, first.generation) {
			t.Fatal("late rejection of old generation affected replacement")
		}
		if !s.authorizations.has(key) || s.authorizations.hasStickyFailure(key) {
			t.Fatal("late rejection altered replacement generation state")
		}
	})
}
