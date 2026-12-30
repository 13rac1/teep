package proxy

import (
	"context"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func authorizedFailureFixture(t *testing.T, upstream *httptest.Server, private *ecdh.PrivateKey) (*Server, *authorizedRequest, *authorization) {
	t.Helper()
	server := newTLSBindingTestServerHandle()
	server.authorizations = newAuthorizationStore(10, 2, time.Second)
	t.Cleanup(server.Close)
	route, err := provider.NewResolvedRoute(upstream.URL, tinfoil.RouterRepo)
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "tinfoil_v3_cloud", AllowAuthorizedRetry: true, AuthorizationKey: provider.AuthorizationKeyEHBP, ClassifyRejection: provider.EHBPRejection, SEVCertsFromProvider: true, E2EEKeyBinding: provider.E2EEKeyBoundByGateway, RouterEvidence: true, BaseURL: upstream.URL, StaticRoute: route, UsesTLSBinding: true, E2EE: true, Encryptor: tinfoil.NewE2EE(), Preparer: tinfoil.NewPreparer("test")}
	key, err := route.AuthorizationKey(prov, "model")
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
	report := &attestation.VerificationReport{Provider: prov.Name, Model: key.Model(), TLSAuthority: route.Authority(), TLSKeyFP: hex.EncodeToString(fp[:]), Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}, {Name: attestation.FactorE2EEUsable, Status: attestation.Skip, Deferred: true, Enforced: true}}}
	candidate, err := newAuthorization(key, report, hex.EncodeToString(private.PublicKey().Bytes()), true, false, testKeyPolicy(key.ProviderName()))
	if err != nil {
		t.Fatal(err)
	}
	value := loadTestAuthorization(t, server.authorizations, key, candidate)
	input := &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model","messages":[{"role":"user","content":"test"}]}`), path: "/v1/chat/completions", contentType: "application/json", endpoint: e2ee.EndpointChat}
	return server, input, value
}

type countedResponseBody struct {
	io.ReadCloser
	closes *atomic.Int32
}

func (b *countedResponseBody) Close() error { b.closes.Add(1); return b.ReadCloser.Close() }

type countResponseCloses struct {
	base   http.RoundTripper
	closes *atomic.Int32
}

func (c countResponseCloses) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.base.RoundTrip(r)
	if resp != nil {
		resp.Body = &countedResponseBody{resp.Body, c.closes}
	}
	return resp, err
}

func TestAuthorizedEncryptedErrors(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct {
			name                           string
			status                         int
			corrupt, truncated, emptyNonce bool
			duplicateNonce                 bool
		}{
			{name: "duplicate_nonce_500", status: 500, duplicateNonce: true},
			{name: "valid_422", status: 422}, {name: "corrupt_422", status: 422, corrupt: true},
			{name: "empty_nonce_422", status: 422, emptyNonce: true},
			{name: "valid_500", status: 500}, {name: "corrupt_500", status: 500, corrupt: true},
			{name: "truncated_200", status: 200, truncated: true}, {name: "valid_200", status: 200},
		} {
			t.Run(tc.name, func(t *testing.T) {
				private := authorizedTestKey(t)
				var requests, closes atomic.Int32
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
					if err != nil {
						t.Error(err)
						return
					}
					_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
					body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte(`{"type":"urn:ietf:params:ehbp:error:key-config"}`)})
					if tc.corrupt {
						body[len(body)-1] ^= 1
					}
					if tc.truncated {
						body = body[:len(body)-1]
					}
					if tc.emptyNonce {
						nonce = ""
					}
					w.Header().Set("Ehbp-Response-Nonce", nonce)
					if tc.duplicateNonce {
						w.Header().Add("Ehbp-Response-Nonce", nonce)
					}
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(tc.status)
					_, _ = w.Write(body)
				}))
				defer upstream.Close()
				server, input, value := authorizedFailureFixture(t, upstream, private)
				client, err := server.pinnedClientForIdentity(input.provider.Name, value.identity)
				if err != nil {
					t.Fatal(err)
				}
				client.Transport = countResponseCloses{client.Transport, &closes}
				recorder := newInferenceRecorder()
				outcome := server.handleAuthorizedEndpoint(t.Context(), recorder, input)
				if requests.Load() != 1 || closes.Load() != 1 {
					t.Fatalf("requests=%d body closes=%d", requests.Load(), closes.Load())
				}
				_, retained := server.authorizations.acquire(input.key)
				if retained == (tc.corrupt || tc.emptyNonce || tc.duplicateNonce) {
					t.Fatalf("authorization retained=%v, corrupt=%v", retained, tc.corrupt)
				}
				if !tc.corrupt && !tc.emptyNonce && !tc.truncated && !tc.duplicateNonce && (recorder.Code != tc.status || !strings.Contains(recorder.Body.String(), "key-config")) {
					t.Fatal("authenticated response was not relayed")
				}
				if tc.corrupt || tc.emptyNonce || tc.duplicateNonce {
					assertResponseCooldown(t, server, input)
				}
				if outcome.attestDur <= 0 || outcome.e2eeDur <= 0 || outcome.upstreamDur <= 0 {
					t.Fatalf("missing phase timing: %+v", outcome)
				}
				wantErrors := int64(1)
				wantStatus := "upstream_failed"
				if tc.status == 200 && !tc.truncated {
					wantErrors, wantStatus = 0, "ok"
				}
				ms := server.stats.getModelStats(input.key.ProviderName(), input.key.Model()+"@"+input.key.Authority())
				if outcome.status != wantStatus || ms.errors.Load() != wantErrors || server.stats.errors.Load() != wantErrors {
					t.Fatalf("status=%s model_errors=%d total_errors=%d", outcome.status, ms.errors.Load(), server.stats.errors.Load())
				}
			})
		}
	})
}

type cancelResponseWriter struct {
	*inferenceRecorder
	cancel context.CancelFunc
}

func (w cancelResponseWriter) Write(_ []byte) (int, error) {
	w.cancel()
	return 0, context.Canceled
}

func TestAuthorizedCancellationRetainsSharedAuthorization(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		private := authorizedTestKey(t)
		var requests atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := requests.Add(1)
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
			body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")})
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			_, _ = w.Write(body)
			if n == 1 {
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
			}
		}))
		defer upstream.Close()
		server, input, first := authorizedFailureFixture(t, upstream, private)
		input.stream = true
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		logs := captureAuthorizationDiagnostics(t, server.authorizations)
		outcome := server.handleAuthorizedEndpoint(ctx, cancelResponseWriter{newInferenceRecorder(), cancel}, input)
		if strings.Contains(logs.String(), "authorized inference failed") {
			t.Fatal("caller cancellation emitted a failure warning")
		}
		diagnostics := diagnosticFields(t, outcome.summary)
		if outcome.status != "canceled" || diagnostics["cancellation_source"] != "caller" {
			t.Fatalf("status=%q", outcome.status)
		}
		if diagnostics["downstream_headers_committed"] != true || diagnostics["downstream_bytes_written"] != int64(0) || diagnostics["response_io_failure"] != "downstream_write" || diagnostics["stream_chunks_processed"] != int64(1) || diagnostics["stream_end_marker_seen"] != false {
			t.Fatalf("unexpected stream diagnostics: %v", diagnostics)
		}
		if n, ok := diagnostics["response_body_bytes_read"].(int64); !ok || n <= 0 {
			t.Fatal("missing response read progress")
		}
		value, ok := server.authorizations.acquire(input.key)
		if !ok || value.generation != first.generation {
			t.Fatal("cancellation invalidated shared authorization")
		}
		next := server.handleAuthorizedEndpoint(t.Context(), newInferenceRecorder(), input)
		if next.status != "ok" || requests.Load() != 2 {
			t.Fatal("another client could not use the existing authorization")
		}
		if _, ok := diagnosticFields(t, next.summary)["downstream_bytes_written"]; ok {
			t.Fatal("successful completion logged the response size")
		}
	})
}

func TestAuthorizedConcurrentProviderModelMetrics(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		private := authorizedTestKey(t)
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
			body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte(`{"error":"busy"}`)})
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write(body)
		}))
		defer upstream.Close()
		server, input, original := authorizedFailureFixture(t, upstream, private)
		server.providers = make(map[string]*provider.Provider)
		models := make([]string, 0, 4)
		for _, name := range []string{"tinfoil_v3_cloud", "tinfoil_v3_direct"} {
			prov := *input.provider
			setTestCapabilities(&prov, name)
			prov.ChatPath = input.path
			server.providers[name] = &prov
			for _, model := range []string{"one", "two"} {
				key, err := input.route.AuthorizationKey(testCapabilityProvider(name), model)
				if err != nil {
					t.Fatal(err)
				}
				report := original.report.Clone()
				report.Provider, report.Model = name, model
				candidate, err := newAuthorization(key, report, original.signingKey, true, false, testKeyPolicy(key.ProviderName()))
				if err != nil {
					t.Fatal(err)
				}
				loadTestAuthorization(t, server.authorizations, key, candidate)
				models = append(models, name+":"+model)
			}
		}
		var wg sync.WaitGroup
		for _, model := range models {
			for range 4 {
				wg.Go(func() {
					body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"test"}]}`, model)
					req := httptest.NewRequest(http.MethodPost, "https://proxy.example/v1/chat/completions", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					rec := newInferenceRecorder()
					server.handleEndpoint(&chatEndpoint)(rec, req)
					if rec.Code != http.StatusServiceUnavailable {
						t.Errorf("HTTP status=%d", rec.Code)
					}
				})
			}
		}
		wg.Wait()
		for _, combined := range models {
			name, model, _ := strings.Cut(combined, ":")
			ms := server.stats.getModelStats(name, model+"@"+input.route.Authority())
			if len(ms.exchange.snapshot()) != 0 {
				t.Error("upstream HTTP 503 counted as an exchange check")
			}
			if ms.requests.Load() != 4 || ms.errors.Load() != 4 {
				t.Errorf("%s: requests=%d errors=%d", combined, ms.requests.Load(), ms.errors.Load())
			}
		}
		if server.stats.requests.Load() != 16 || server.stats.errors.Load() != 16 || server.stats.cacheHits.Load() != 16 {
			t.Fatal("aggregate request, error, or cache counts differ")
		}
	})
}

func assertResponseCooldown(t *testing.T, server *Server, input *authorizedRequest) {
	t.Helper()
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			_, _, err := server.loadAuthorization(t.Context(), input.provider, input.route, input.key)
			if failure, ok := errors.AsType[*httpError](err); !ok || failure.code != 503 {
				t.Errorf("failed response did not throttle acquisition: %v", err)
			}
		})
	}
	wg.Wait()
}

func TestAuthorizedStreamDecryptionFailureSurvivesCallerCancellation(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		private := authorizedTestKey(t)
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
			body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte("data: {}\n\n")})
			body[len(body)-1] ^= 1
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			_, _ = w.Write(body)
		}))
		defer upstream.Close()
		server, input, _ := authorizedFailureFixture(t, upstream, private)
		input.stream = true
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		out, err := server.inferAuthorized(ctx, cancelResponseWriter{newInferenceRecorder(), cancel}, input)
		if !errors.Is(err, e2ee.ErrDecryptionFailed) || !errors.Is(err, context.Canceled) {
			t.Fatalf("lost response failure or cancellation: %v", err)
		}
		if !classifyAuthorizedFailure(ctx, err, &out) || out.status == "canceled" {
			t.Fatal("caller cancellation suppressed the decryption failure")
		}
		if got := server.authorizedStats(input).exchange.snapshot()[attestation.FactorE2EEUsable]; got != (exchangeCounts{EnforcedFailures: 1}) {
			t.Errorf("decryption checks = %+v", got)
		}
		if _, ok := server.authorizations.acquire(input.key); ok {
			t.Fatal("decryption failure retained authorization")
		}
	})
}

func TestAuthorizedStreamFailureSurvivesCallerCancellation(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct{ name, body, diagnostic string }{
			{"error_event", "event: error\n\n", "upstream SSE error event"},
			{"invalid_completion", "data: [DONE]\n\ndata: unexpected\n\n", "unexpected SSE data after end marker"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				private := authorizedTestKey(t)
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
					if err != nil {
						t.Error(err)
						return
					}
					_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
					body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte(tc.body)})
					w.Header().Set("Ehbp-Response-Nonce", nonce)
					_, _ = w.Write(body)
				}))
				defer upstream.Close()
				server, input, first := authorizedFailureFixture(t, upstream, private)
				input.stream = true
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				logs := captureAuthorizationDiagnostics(t, server.authorizations)
				out := server.handleAuthorizedEndpoint(ctx, cancelResponseWriter{newInferenceRecorder(), cancel}, input)
				if out.status != "upstream_failed" {
					t.Fatalf("status=%s", out.status)
				}
				for _, field := range []string{"level=WARN", "authorized inference failed", tc.diagnostic} {
					if !strings.Contains(logs.String(), field) {
						t.Fatalf("missing %q in logs: %s", field, logs.String())
					}
				}
				if value, ok := server.authorizations.acquire(input.key); !ok || value.generation != first.generation {
					t.Fatal("non-cryptographic stream failure invalidated authorization")
				}
			})
		}
	})
}
