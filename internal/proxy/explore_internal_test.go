package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestHandleExplorePage_Status(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/explore", http.NoBody)
	rec := httptest.NewRecorder()
	s.handleExplorePage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type = %q, want text/html; charset=utf-8", ct)
	}
}

func TestHandleExplorePage_ValidHTML(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/explore", http.NoBody)
	rec := httptest.NewRecorder()
	s.handleExplorePage(rec, req)

	body := rec.Body.String()
	if _, err := html.Parse(strings.NewReader(body)); err != nil {
		t.Fatalf("HTML parse error: %v", err)
	}
	for _, want := range []string{"<title>TEE Proof — explore</title>", `<span class="word">TEE Proof</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("explore page missing %q", want)
		}
	}
	if !strings.Contains(body, "/v1/models") {
		t.Error("explore page missing /v1/models fetch")
	}
}

func TestHandleExploreAttest_InvalidJSON(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader("{bad"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreAttest(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestHandleExploreAttest_EmptyModel(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader(`{"model":""}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreAttest(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestHandleExploreAttest_UnknownProvider(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"nope:model"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreAttest(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "unknown model") {
		t.Errorf("body = %q, want 'unknown model' error", rec.Body.String())
	}
}

func TestHandleExploreInfer_InvalidJSON(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/explore/infer", strings.NewReader("{bad"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreInfer(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestHandleExploreInfer_UnknownProvider(t *testing.T) {
	s := newTestServer(t)
	req := httptest.NewRequest(http.MethodPost, "/explore/infer", strings.NewReader(`{"model":"nope:model"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreInfer(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

// newExploreTestServer returns a Server with a mock TLS upstream server and
// provider so loopbackInfer and explore handlers exercise the real
// endpointHandler pathway without test hooks in production code.
func newExploreTestServer(t *testing.T, chatHandler http.HandlerFunc) *Server {
	t.Helper()
	route, err := provider.NewResolvedRoute("https://test.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{
		Name:              "testprov",
		BaseURL:           "https://test.example.com",
		StaticRoute:       route,
		ChatPath:          "/v1/chat/completions",
		E2EE:              false,
		SupplyChainPolicy: attestation.NoSupplyChainPolicy(),
	}
	s := &Server{
		cfg:            &config.Config{ListenAddr: "127.0.0.1:8337"},
		negCache:       attestation.NewNegativeCache(0),
		authorizations: newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout),
		mux:            http.NewServeMux(),
		stats:          stats{startTime: time.Now(), models: make(map[string]*modelStats)},
		composeSources: attestation.NewComposeSources(nil, true),
		providers:      map[string]*provider.Provider{"testprov": prov},
	}
	t.Cleanup(s.authorizations.close)
	if chatHandler != nil {
		upstream := httptest.NewTLSServer(chatHandler)
		t.Cleanup(upstream.Close)
		upstreamRoute, err := provider.NewResolvedRoute(upstream.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		prov.BaseURL = upstream.URL
		prov.StaticRoute = upstreamRoute
		s.upstreamClient = upstream.Client()
		key, err := upstreamRoute.AuthorizationKey(prov, "test-model")
		if err != nil {
			t.Fatal(err)
		}
		candidate, err := newAuthorization(key, &attestation.VerificationReport{
			Provider: "testprov",
			Model:    "test-model",
			Factors: []attestation.FactorResult{
				{Name: attestation.FactorNonceMatch, Status: attestation.Pass},
			},
		}, "", false, false, keyPolicyOf(prov))
		if err != nil {
			t.Fatal(err)
		}
		loadTestAuthorization(t, s.authorizations, key, candidate)
	}
	return s
}

func TestLoopbackInfer_Success(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		upstream := &publicationUpstream{decrypt: true}
		var evict func()
		ready := make(chan struct{})
		origin := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-ready
			if len(upstream.modelKeys()) == 1 {
				evict()
			}
			upstream.ServeHTTP(w, r)
		})).URL
		s, _, first := veniceStoreServer(t, origin, attestation.FormatDstack, true)
		evict = func() { s.authorizations.invalidate(first.key) }
		close(ready)

		body := []byte(`{"model":"venice:model","messages":[{"role":"user","content":"hi"}]}`)
		for attempt := 1; attempt <= 2; attempt++ {
			resp := s.loopbackInfer(t.Context(), "venice:model", body)
			if resp.Error != "" || resp.Blocked || resp.Response != "hello" {
				t.Fatalf("request %d did not return a decrypted Venice reply", attempt)
			}
			if !resp.E2EE {
				t.Errorf("request %d did not report active E2EE", attempt)
			}
		}
		if s.stats.cacheHits.Load() != 2 || len(upstream.modelKeys()) != 2 {
			t.Fatal("expected two cache hits and two upstream requests")
		}
		if s.authorizations.has(first.key) {
			t.Fatal("expected the report to remain evicted")
		}
	})
}

func TestLoopbackInfer_HTTPError(t *testing.T) {
	s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad request", http.StatusBadRequest)
	})

	body, _ := json.Marshal(map[string]any{
		"model":    "testprov:test-model",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})

	resp := s.loopbackInfer(context.Background(), "testprov:test-model", body)
	if resp.Error == "" {
		t.Fatal("expected error for HTTP 400")
	}
	if resp.Error != "HTTP 400" {
		t.Error("expected only HTTP 400")
	}
}

func TestLoopbackInfer_BlockedResponse(t *testing.T) {
	s := newExploreTestServer(t, nil)
	s.providers["testprov"].Attester = &mockAttester{}

	body, _ := json.Marshal(map[string]any{
		"model":    "testprov:test-model",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})

	resp := s.loopbackInfer(context.Background(), "testprov:test-model", body)
	if !resp.Blocked {
		t.Error("blocked = false, want true")
	}
	if resp.Report == nil {
		t.Fatal("report = nil, want non-nil")
	}
	if resp.Report.Provider != "testprov" {
		t.Errorf("report.Provider = %q, want testprov", resp.Report.Provider)
	}
}

func TestLoopbackInfer_InvalidReply(t *testing.T) {
	for _, body := range []string{
		`{"provider":"testprov","factors":[]}`,
		`{"choices":[],"choices":[]}`,
		`{"choices":[null]}`,
		`{"choices":[{}]}`,
		`{"choices":[{"message":null}]}`,
		`{"choices":[{"message":{"content":"first"}},null]}`,
		`{"choices":[],"error":{"message":"failed"}}`,
		`{"choices":[{"message":{"content":"first"}}],"error":"failed"}`,
		`{"choices":null}`,
		`{"choices":[{"message":{"content":true}}]}`,
	} {
		s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, body)
		})
		got := s.loopbackInfer(t.Context(), "testprov:test-model", []byte(`{"model":"testprov:test-model","messages":[{"role":"user","content":"hi"}]}`))
		if got.Error != "invalid chat response" || got.Blocked || got.Report != nil || got.Response != "" || got.E2EE {
			t.Error("expected a fixed error without a report for invalid chat JSON")
		}
	}
}

func TestLoopbackInfer_NullableContent(t *testing.T) {
	s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":null}}],"error":null}`)
	})
	got := s.loopbackInfer(t.Context(), "testprov:test-model", []byte(`{"model":"testprov:test-model","messages":[{"role":"user","content":"hi"}]}`))
	if got.Error != "" || got.Blocked || got.Response != "" {
		t.Error("expected a valid reply with nullable content")
	}
}

func TestLoopbackInfer_EmptyChoices(t *testing.T) {
	s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"choices": []any{}})
	})

	body, _ := json.Marshal(map[string]any{
		"model":    "testprov:test-model",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})

	resp := s.loopbackInfer(context.Background(), "testprov:test-model", body)
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Response != "" {
		t.Errorf("response = %q, want empty for no choices", resp.Response)
	}
}

func TestLoopbackInfer_NoE2EEWithoutCache(t *testing.T) {
	s, prov := newReportTestServer(t, &mockAttester{err: errors.New("attestation unavailable")})
	prov.E2EE = true
	body := []byte(`{"model":"venice:model","messages":[{"role":"user","content":"hi"}]}`)
	resp := s.loopbackInfer(t.Context(), "venice:model", body)
	if s.stats.cacheMisses.Load() != 1 || resp.Error == "" || resp.E2EE {
		t.Fatal("expected a cache miss and failed attestation without E2EE")
	}
	if len(s.authorizations.snapshots()) != 0 {
		t.Fatal("unexpected authorization after failed fetch")
	}
}

func TestHandleExploreInfer_Success(t *testing.T) {
	s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": "Hello!"}},
			},
		})
	})

	req := httptest.NewRequest(http.MethodPost, "/explore/infer", strings.NewReader(`{"model":"testprov:test-model"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreInfer(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	var resp exploreInferResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Response != "Hello!" {
		t.Errorf("response = %q, want %q", resp.Response, "Hello!")
	}
	if resp.LatencyMs < 0 {
		t.Errorf("latency_ms = %d, want >= 0", resp.LatencyMs)
	}
}

func TestHandleExploreAttest_Success(t *testing.T) {
	s := newExploreTestServer(t, nil)
	s.providers["testprov"].Attester = &mockAttester{}

	req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"testprov:test-model"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreAttest(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}

	var report attestation.VerificationReport
	if err := json.NewDecoder(rec.Body).Decode(&report); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if report.Provider != "testprov" {
		t.Errorf("Provider = %q, want testprov", report.Provider)
	}

	// A blocked report must not publish an authorization into the store.
	if len(s.authorizations.snapshots()) != 0 {
		t.Error("explore attestation published a blocked authorization")
	}
}

func TestHandleExploreAttest_NoAttester(t *testing.T) {
	s := newExploreTestServer(t, nil)
	// testprov has no Attester set, so fetchAndVerify returns nil.

	req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader(`{"model":"testprov:test-model"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.handleExploreAttest(rec, req)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 when no attester", rec.Code)
	}
}

func TestExploreUpstreamErrors(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		const marker = "private-upstream-error"
		for _, tc := range []struct {
			name string
			code int
			body string
		}{
			{"short", 400, marker},
			{"report", 502, `{"provider":"venice","model":"model","factors":[]}`},
			{"large", 500, strings.Repeat(marker, (1<<20)/len(marker)+1)},
		} {
			for _, authorized := range []bool{false, true} {
				path := "report-cache"
				if authorized {
					path = "authorization"
				}
				t.Run(path+"/"+tc.name, func(t *testing.T) {
					var calls atomic.Int32
					upstream := func(w http.ResponseWriter, _ *http.Request) {
						calls.Add(1)
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.code)
						_, _ = io.WriteString(w, tc.body)
					}
					var s *Server
					model := "testprov:test-model"
					if authorized {
						ts := authority.NewTLSServer(t, http.HandlerFunc(upstream))
						s, _, _ = veniceStoreServer(t, ts.URL, attestation.FormatDstack, true)
						model = "venice:model"
					} else {
						s = newExploreTestServer(t, upstream)
					}
					req := httptest.NewRequest(http.MethodPost, "/explore/infer", strings.NewReader(`{"model":"`+model+`"}`))
					rec := httptest.NewRecorder()
					s.handleExploreInfer(rec, req)
					if calls.Load() != 1 || rec.Code != http.StatusOK {
						t.Fatal("expected one upstream call and an Explore result")
					}
					var got exploreInferResponse
					if _, _, err := jsonstrict.Unmarshal(rec.Body.Bytes(), &got); err != nil {
						t.Fatal("invalid Explore response")
					}
					if got.Error != fmt.Sprintf("HTTP %d", tc.code) || got.Report != nil || got.Blocked || got.Response != "" || got.E2EE || strings.Contains(rec.Body.String(), marker) {
						t.Error("Explore must report only the HTTP status for an upstream error")
					}
				})
			}
		}
	})
}

func TestHandleExplorePage_WithProviders(t *testing.T) {
	s := newExploreTestServer(t, nil)
	req := httptest.NewRequest(http.MethodGet, "/explore", http.NoBody)
	rec := httptest.NewRecorder()
	s.handleExplorePage(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	if !strings.Contains(body, "testprov") {
		t.Error("explore page missing provider name 'testprov'")
	}
	if _, err := html.Parse(strings.NewReader(body)); err != nil {
		t.Fatalf("HTML parse error: %v", err)
	}
}

func TestExploreHandlers_RejectOversizeRequestBodies(t *testing.T) {
	t.Parallel()
	s := newExploreTestServer(t, nil)
	oversize := `{"model":"` + strings.Repeat("a", 4100) + `"}`

	for _, tc := range []struct {
		name    string
		path    string
		handler http.HandlerFunc
	}{
		{"attest", "/explore/attest", s.handleExploreAttest},
		{"infer", "/explore/infer", s.handleExploreInfer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(oversize))
			rec := httptest.NewRecorder()
			tc.handler(rec, req)
			if rec.Code != http.StatusRequestEntityTooLarge {
				t.Errorf("status = %d, want 413", rec.Code)
			}
		})
	}
}
