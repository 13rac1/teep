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

	"golang.org/x/net/html"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/venice"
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
	prov := &provider.Provider{
		Name:              "testprov",
		BaseURL:           "https://test.example.com",
		ChatPath:          "/v1/chat/completions",
		E2EE:              false,
		SupplyChainPolicy: attestation.NoSupplyChainPolicy(),
	}
	s := &Server{
		cfg:             &config.Config{ListenAddr: "127.0.0.1:8337"},
		cache:           attestation.NewCache(10 * time.Minute),
		negCache:        attestation.NewNegativeCache(0),
		signingKeyCache: attestation.NewSigningKeyCache(signingKeyCacheTTL),
		authorizations:  newAuthorizationStore(maxAuthorizations, maxAuthorizationVerifications, authorizationVerificationTimeout),
		reportAdmission: make(chan struct{}, maxAuthorizationVerifications),
		reportEpochs:    make(map[providerModelKey]uint64),
		reportPubs:      make(map[providerModelKey]uint64),
		mux:             http.NewServeMux(),
		stats:           stats{startTime: time.Now(), models: make(map[string]*modelStats)},
		composeSources:  attestation.NewComposeSources(nil, true),
		providers:       map[string]*provider.Provider{"testprov": prov},
	}
	t.Cleanup(s.authorizations.close)
	if chatHandler != nil {
		upstream := httptest.NewTLSServer(chatHandler)
		t.Cleanup(upstream.Close)
		prov.BaseURL = upstream.URL
		s.upstreamClient = upstream.Client()
		s.cache.Put("testprov", "test-model", &attestation.VerificationReport{
			Provider: "testprov",
			Model:    "test-model",
			Factors: []attestation.FactorResult{
				{Name: attestation.FactorNonceMatch, Status: attestation.Pass},
			},
		})
	}
	return s
}

func TestLoopbackInfer_Success(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		upstream := &publicationUpstream{decrypt: true}
		s, prov := newReportTestServer(t, &mockAttester{err: errors.New("unexpected fetch")})
		prov.E2EE = true
		prov.Encryptor = venice.NewE2EE()
		key := providerModelKey{prov.Name, "model"}
		prov.BaseURL = authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Evict the report during the second request, after key selection.
			if len(upstream.modelKeys()) == 1 {
				s.cache.Delete(key.provider, key.model)
			}
			upstream.ServeHTTP(w, r)
		})).URL
		raw := &attestation.RawAttestation{SigningKey: newVeniceSigningKey(t)}
		if _, err := s.publishReport(t.Context(), prov, key.model, key, s.reportEpoch(key), attestation.AdmissionTime{}, bindingReport(), raw); err != nil {
			t.Fatal(err)
		}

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
		if _, ok := s.cache.Get(key.provider, key.model); ok {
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
	if !strings.Contains(resp.Error, "HTTP 400") {
		t.Errorf("error = %q, want to contain 'HTTP 400'", resp.Error)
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
	if _, ok := s.cache.Get(prov.Name, "model"); ok {
		t.Fatal("unexpected report after failed fetch")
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

	// The report cache accepts only shared verifications, which check for
	// invalidation before they publish.
	if _, ok := s.cache.Get("testprov", "test-model"); ok {
		t.Error("explore attestation wrote the report cache")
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

func TestLoopbackInfer_LargeErrorBodyTruncated(t *testing.T) {
	largeBody := strings.Repeat("x", 2000)
	s := newExploreTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, largeBody, http.StatusInternalServerError)
	})

	body, _ := json.Marshal(map[string]any{
		"model":    "testprov:test-model",
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})

	resp := s.loopbackInfer(context.Background(), "testprov:test-model", body)
	if resp.Error == "" {
		t.Fatal("expected error")
	}
	if len(resp.Error) > 600 {
		t.Errorf("error body not truncated: len=%d", len(resp.Error))
	}
	if !strings.Contains(resp.Error, "truncated") {
		t.Error("truncated error should contain 'truncated' indicator")
	}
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
