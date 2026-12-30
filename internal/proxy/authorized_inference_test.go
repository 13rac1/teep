package proxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/net/http2"
)

type authorizedConnectionID struct{}

func TestAuthorizedEHBPConcurrentHTTP2(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		private := authorizedTestKey(t)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		arrived := make(chan struct{})
		var connectionCount atomic.Int32
		var keysMu sync.Mutex
		var keys [][]byte
		var requests atomic.Int32
		var connections sync.Map
		upstream := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Error("inference did not use HTTP/2")
			}
			connections.Store(r.Context().Value(authorizedConnectionID{}), true)
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			plaintext := decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
			if len(plaintext) == 0 {
				t.Error("empty encrypted request")
			}
			keysMu.Lock()
			for _, previous := range keys {
				if subtle.ConstantTimeCompare(previous, encap) == 1 {
					t.Error("encryption session reused")
				}
			}
			keys = append(keys, encap)
			keysMu.Unlock()
			n := requests.Add(1)
			if n == 65 {
				close(arrived)
			}
			if n > 1 {
				select {
				case <-arrived:
				case <-ctx.Done():
					t.Error("concurrent handlers did not arrive")
					return
				}
			}
			chunk, _ := json.Marshal(map[string]any{"id": "test", "choices": []any{map[string]any{"index": 0, "delta": map[string]string{"content": string(plaintext)}, "finish_reason": nil}}})
			encrypted, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte("data: " + string(chunk) + "\n\ndata: [DONE]\n\n")})
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			_, _ = w.Write(encrypted)
		}), func(ts *httptest.Server) {
			ts.Config.TLSConfig = ts.TLS
			ts.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
				return context.WithValue(ctx, authorizedConnectionID{}, connectionCount.Add(1))
			}
			if err := http2.ConfigureServer(ts.Config, &http2.Server{MaxConcurrentStreams: 64}); err != nil {
				t.Fatal(err)
			}
		})
		fingerprint := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
		fp := hex.EncodeToString(fingerprint[:])
		defer upstream.Close()
		server := newTLSBindingTestServerHandle()
		server.authorizations = newAuthorizationStore(10, 2, time.Second)
		defer server.Close()
		route, err := provider.NewResolvedRoute(upstream.URL, tinfoil.RouterRepo)
		if err != nil {
			t.Fatal(err)
		}
		prov := &provider.Provider{Name: "tinfoil_v3_cloud", AllowAuthorizedRetry: true, AuthorizationKey: provider.AuthorizationKeyEHBP, ClassifyRejection: provider.EHBPRejection, SEVCertsFromProvider: true, E2EEKeyBinding: provider.E2EEKeyBoundByGateway, RouterEvidence: true, BaseURL: upstream.URL, StaticRoute: route, UsesTLSBinding: true, E2EE: true, Encryptor: tinfoil.NewE2EE(), Preparer: tinfoil.NewPreparer("test")}
		key, err := route.AuthorizationKey(prov, "model")
		if err != nil {
			t.Fatal(err)
		}
		report := &attestation.VerificationReport{Provider: prov.Name, Model: "model", TLSAuthority: route.Authority(), TLSKeyFP: fp, Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}, {Name: attestation.FactorE2EEUsable, Status: attestation.Skip}}}
		value, err := newAuthorization(key, report, hex.EncodeToString(private.PublicKey().Bytes()), true, false, testKeyPolicy(key.ProviderName()))
		if err != nil {
			t.Fatal(err)
		}
		loadTestAuthorization(t, server.authorizations, key, value)
		input := &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model","messages":[{"role":"user","content":"test"}]}`), path: "/v1/chat/completions", contentType: "application/json", endpoint: e2ee.EndpointChat}
		// Establish one pooled connection, then verify concurrent encrypted use.
		if _, err := server.inferAuthorized(ctx, newInferenceRecorder(), input); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for i := range 64 {
			wg.Go(func() {
				rec := newInferenceRecorder()
				request := *input
				request.body = []byte(fmt.Sprintf(`{"model":"model","messages":[{"role":"user","content":"request-%d"}]}`, i))
				request.stream = i%2 == 0
				used, err := server.inferAuthorized(ctx, rec, &request)
				if err != nil {
					t.Error(err)
				} else if used.report == nil || rec.Code != 200 || !strings.Contains(rec.Body.String(), fmt.Sprintf("request-%d", i)) {
					t.Error("missing successful attempt report")
				}
			})
		}
		wg.Wait()
		count := 0
		connections.Range(func(_, _ any) bool { count++; return true })
		if requests.Load() != 65 || count != 1 {
			t.Fatalf("requests=%d connections=%d", requests.Load(), count)
		}
	})
}

func TestAuthorizedRejectionPreservesReplacement(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		server := newTLSBindingTestServerHandle()
		server.authorizations = newAuthorizationStore(10, 2, time.Second)
		defer server.Close()
		oldKey, newKey := authorizedTestKey(t), authorizedTestKey(t)
		var requests atomic.Int32
		var old *authorization
		var replacement *authorization
		var key provider.AuthorizationKey
		upstream, fp := newTLSBindingTestServerWithHandler(t, authority, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if requests.Add(1) == 1 {
				// A simultaneous request has already replaced the rejected generation.
				server.authorizations.deleteGeneration(key, old.generation)
				_, _, loadErr := server.authorizations.load(r.Context(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
					return authorizationVerification{candidate: replacement}, nil
				})
				if loadErr != nil {
					t.Error(loadErr)
					return
				}
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = io.WriteString(w, `{"type":"urn:ietf:params:ehbp:error:key-config"}`)
				return
			}
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			decryptAuthorizedTestRequest(t, newKey, encap, io.LimitReader(r.Body, 1<<20))
			encrypted, nonce := encryptAuthorizedTestResponse(t, newKey, encap, [][]byte{[]byte("data: {\"id\":\"test\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":null}]}\n\ndata: [DONE]\n\n")})
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			_, _ = w.Write(encrypted)
		}))
		defer upstream.Close()
		route, err := provider.NewResolvedRoute(upstream.URL, tinfoil.RouterRepo)
		if err != nil {
			t.Fatal(err)
		}
		key, err = route.AuthorizationKey(testCapabilityProvider("tinfoil_v3_cloud"), "model")
		if err != nil {
			t.Fatal(err)
		}
		report := &attestation.VerificationReport{Provider: key.ProviderName(), Model: key.Model(), TLSAuthority: route.Authority(), TLSKeyFP: fp, Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}, {Name: attestation.FactorE2EEUsable, Status: attestation.Skip}}}
		candidate, err := newAuthorization(key, report, hex.EncodeToString(oldKey.PublicKey().Bytes()), true, false, testKeyPolicy(key.ProviderName()))
		if err != nil {
			t.Fatal(err)
		}
		replacement, err = newAuthorization(key, report, hex.EncodeToString(newKey.PublicKey().Bytes()), true, false, testKeyPolicy(key.ProviderName()))
		if err != nil {
			t.Fatal(err)
		}
		replacement.report.Metadata = map[string]string{"generation": "replacement"}
		old = loadTestAuthorization(t, server.authorizations, key, candidate)
		prov := testCapabilityProvider(key.ProviderName())
		prov.BaseURL, prov.StaticRoute, prov.UsesTLSBinding, prov.E2EE = upstream.URL, route, true, true
		prov.Encryptor, prov.Preparer = tinfoil.NewE2EE(), tinfoil.NewPreparer("test")
		logs := captureAuthorizationDiagnostics(t, server.authorizations)
		used, err := server.inferAuthorized(context.Background(), newInferenceRecorder(), &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model"}`), path: "/v1/chat/completions", contentType: "application/json", endpoint: e2ee.EndpointChat})
		if err != nil {
			t.Fatal(err)
		}
		retryLog := ""
		for line := range strings.SplitSeq(logs.String(), "\n") {
			if strings.Contains(line, "authorized inference retry scheduled") {
				retryLog = line
			}
		}
		// An early HTTP/2 rejection can abort the request body write, so
		// response_header_wait is optional. TestInferenceTimingHeaderWaitAndReuse
		// checks that duration after a successful WroteRequest callback.
		for _, field := range []string{"upstream_status_code=422", "retry_reason=model_key_rejected", "upstream rejected the attested model key", fmt.Sprintf("authorization_generation=%d", old.generation)} {
			if !strings.Contains(retryLog, field) {
				t.Fatalf("missing %q in retry log: %s", field, retryLog)
			}
		}
		if requests.Load() != 2 || used.report.Metadata["generation"] != "replacement" {
			t.Fatal("retry did not use replacement authorization")
		}
		fields := diagnosticFields(t, used.summary)
		if fields["inference_attempts"] != int64(2) || fields["retry_reason"] != "model_key_rejected" {
			t.Fatalf("missing retry diagnostics: %v", fields)
		}
		current, ok := server.authorizations.acquire(key)
		if !ok || current.generation == old.generation {
			t.Fatal("rejection erased replacement generation")
		}
		published, ok := fields["authorization_published_at"].(time.Time)
		if fields["authorization_generation"] != uint64(current.generation) || !ok || !published.Equal(current.publishedAt) || fields["authority"] != current.identity.Authority() {
			t.Fatalf("successful retry did not report the replacement identity: %v", fields)
		}
	})
}

func TestAuthorizedReportLookup(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	server.authorizations = newAuthorizationStore(10, 2, time.Second)
	defer server.Close()
	key, value := testAuthorizationCandidate(t, "model")
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	server.providers = map[string]*provider.Provider{"neardirect": {Name: "neardirect", AllowAuthorizedRetry: true, AuthorizationKey: provider.AuthorizationKeyNearModel, ClassifyRejection: provider.NearDirectRejection, ReportRoute: provider.ReportRouteEstablished, UsesTLSBinding: true, StaticRoute: route, Attester: neardirect.NewAttester(route.BaseURL(), "test")}}
	loadTestAuthorization(t, server.authorizations, key, value)
	req := httptest.NewRequest(http.MethodGet, "https://proxy.test/report?provider=neardirect&model=model", http.NoBody)
	rec := newInferenceRecorder()
	server.handleReport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d", rec.Code)
	}
	// A sticky inference request may have selected a different authority from
	// today's default route. Explicit lookup must use the cached scope directly.
	server.providers["neardirect"].ResolveRoute = func(context.Context, string) (provider.ResolvedRoute, error) {
		t.Error("explicit report lookup performed discovery")
		return provider.ResolvedRoute{}, errors.New("discovery unavailable")
	}
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"provider=neardirect&model=model&authority=a.near.ai", http.StatusOK},
		{"provider=neardirect&model=model&authority=other.near.ai", http.StatusNotFound},
		{"provider=neardirect&model=other&authority=a.near.ai", http.StatusNotFound},
		{"provider=neardirect&model=model&authority=", http.StatusBadRequest},
		{"provider=neardirect&model=model&authority=a.near.ai/path", http.StatusBadRequest},
		{"provider=neardirect&model=model&authority=user@a.near.ai", http.StatusBadRequest},
		{"provider=neardirect&model=model&authority=a.near.ai&authority=b.near.ai", http.StatusBadRequest},
		{"provider=neardirect&model=model&authority=%ZZ", http.StatusBadRequest},
	} {
		rec := newInferenceRecorder()
		server.handleReport(rec, httptest.NewRequest(http.MethodGet, "https://proxy.test/report?"+tc.query, http.NoBody))
		if rec.Code != tc.status {
			t.Fatalf("query=%q status=%d want=%d", tc.query, rec.Code, tc.status)
		}
	}
	server.providers["neardirect"].ResolveRoute = nil

	server.authorizations.invalidate(key)
	rec = newInferenceRecorder()
	server.handleReport(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("invalidated report status=%d", rec.Code)
	}
}

type emptyAuthorizationAttester struct{}

func (emptyAuthorizationAttester) FetchAttestation(context.Context, string, attestation.Nonce) (*attestation.RawAttestation, error) {
	return &attestation.RawAttestation{}, nil
}

func TestAuthorizationBlockedInferenceNeverForwards(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var requests atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
		defer upstream.Close()
		server, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{"neardirect": {Name: "neardirect", BaseURL: upstream.URL}}})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		route, err := provider.NewResolvedRoute(upstream.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		prov := server.providers["neardirect"]
		prov.ResolveRoute = nil
		prov.StaticRoute = route
		prov.Attester = emptyAuthorizationAttester{}
		for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable} {
			request := httptest.NewRequest(http.MethodPost, "https://proxy.test/v1/chat/completions", strings.NewReader(`{"model":"neardirect:any-dynamic-model","messages":[{"role":"user","content":"test"}]}`))
			rec := newInferenceRecorder()
			server.ServeHTTP(rec, request)
			if rec.Code != status {
				t.Fatalf("blocked status=%d want %d", rec.Code, status)
			}
		}
		const model = "neardirect:explore-model"
		body := []byte(`{"model":"neardirect:explore-model","messages":[{"role":"user","content":"test"}]}`)
		blocked := server.loopbackInfer(t.Context(), model, body)
		if !blocked.Blocked || blocked.Report == nil || !blocked.Report.Blocked() || blocked.Report.Provider != prov.Name || blocked.Error != "attestation blocked (HTTP 502)" {
			t.Fatal("Explore lost the local refusal")
		}
		cooldown := server.loopbackInfer(t.Context(), model, body)
		if cooldown.Blocked || cooldown.Report != nil || cooldown.Error != "HTTP 503" {
			t.Fatal("Explore treated cooldown as an attestation report")
		}
		if requests.Load() != 0 || len(server.authorizations.snapshots()) != 0 {
			t.Fatal("failed factor authorized inference")
		}
	})
}

func TestAuthorizedDecryptFailureRequiresFreshAuthorization(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		private := authorizedTestKey(t)
		var requests atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			encap, err := hex.DecodeString(r.Header.Get("Ehbp-Encapsulated-Key"))
			if err != nil {
				t.Error(err)
				return
			}
			_ = decryptAuthorizedTestRequest(t, private, encap, io.LimitReader(r.Body, 1<<20))
			body, nonce := encryptAuthorizedTestResponse(t, private, encap, [][]byte{[]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n")})
			if requests.Add(1) == 1 {
				body[len(body)-1] ^= 1
			}
			w.Header().Set("Ehbp-Response-Nonce", nonce)
			_, _ = w.Write(body)
		}))
		defer upstream.Close()
		server := newTLSBindingTestServerHandle()
		server.authorizations = newAuthorizationStore(10, 2, time.Second)
		defer server.Close()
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
		report := &attestation.VerificationReport{Provider: prov.Name, Model: "model", TLSAuthority: route.Authority(), TLSKeyFP: hex.EncodeToString(fp[:]), Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}, {Name: attestation.FactorE2EEUsable, Status: attestation.Skip}}}
		candidate, err := newAuthorization(key, report, hex.EncodeToString(private.PublicKey().Bytes()), true, false, testKeyPolicy(key.ProviderName()))
		if err != nil {
			t.Fatal(err)
		}
		first := loadTestAuthorization(t, server.authorizations, key, candidate)
		input := &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model","messages":[{"role":"user","content":"test"}]}`), path: "/v1/chat/completions", contentType: "application/json", endpoint: e2ee.EndpointChat}
		if _, err := server.inferAuthorized(t.Context(), newInferenceRecorder(), input); err == nil {
			t.Fatal("unauthenticated response accepted")
		}
		if _, ok := server.authorizations.acquire(key); ok || requests.Load() != 1 {
			t.Fatal("failed authorization retained or decryption failure replayed")
		}
		fresh := loadTestAuthorization(t, server.authorizations, key, candidate)
		if first.generation == fresh.generation {
			t.Fatal("recovery reused failed authorization")
		}
		recorder := newInferenceRecorder()
		if _, err := server.inferAuthorized(t.Context(), recorder, input); err != nil {
			t.Fatal(err)
		}
		current, ok := server.authorizations.acquire(key)
		if !ok || requests.Load() != 2 || !strings.Contains(recorder.Body.String(), "ok") {
			t.Fatal("fresh authorization did not recover inference")
		}
		for _, factor := range current.report.Factors {
			if factor.Name == attestation.FactorE2EEUsable && factor.Status == attestation.Pass {
				return
			}
		}
		t.Fatal("successful response did not promote current report")
	})
}
