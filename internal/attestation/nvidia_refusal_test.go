package attestation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newJWKSTLSServer serves the JWKS body for key and kid over TLS and counts
// the requests it receives.
func newJWKSTLSServer(t *testing.T, body []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestVerifyNRASRefusesInvalidURL(t *testing.T) {
	v := NewNVIDIAVerifier("https://nras.invalid\x7f", "")
	res := v.VerifyNRAS(context.Background(), `{"arch":"HOPPER"}`, http.DefaultClient)
	if res.SignatureErr == nil || !strings.Contains(res.SignatureErr.Error(), "build NRAS request") {
		t.Fatalf("SignatureErr = %v, want build NRAS request", res.SignatureErr)
	}
	if res.OverallResult {
		t.Error("OverallResult = true for a request that was never sent")
	}
}

func TestVerifyNRASRefusesTruncatedBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		truncatedBody(w, `[["JWT","`)
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier(srv.URL, "")
	res := v.VerifyNRAS(context.Background(), `{}`, srv.Client())
	if res.SignatureErr == nil || !strings.Contains(res.SignatureErr.Error(), "read NRAS response") {
		t.Fatalf("SignatureErr = %v, want read NRAS response", res.SignatureErr)
	}
}

func TestVerifyNRASRefusesUnparsableResponse(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[["OTHER","not-a-jwt"]]`))
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier(srv.URL, "")
	res := v.VerifyNRAS(context.Background(), `{}`, srv.Client())
	if res.SignatureErr == nil || !strings.Contains(res.SignatureErr.Error(), "parse NRAS response") {
		t.Fatalf("SignatureErr = %v, want parse NRAS response", res.SignatureErr)
	}
	if res.OverallResult {
		t.Error("OverallResult = true for a response without a JWT")
	}
}

func TestFetchAndCacheJWKSRefusesInvalidURL(t *testing.T) {
	v := NewNVIDIAVerifier("", "")
	t.Cleanup(v.Shutdown)
	_, err := v.fetchAndCacheJWKS(context.Background(), "https://jwks.invalid\x7f", http.DefaultClient)
	if err == nil || !strings.Contains(err.Error(), "build JWKS request") {
		t.Fatalf("err = %v, want build JWKS request", err)
	}
}

func TestFetchAndCacheJWKSRefusesTruncatedBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		truncatedBody(w, `{"keys":[`)
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)
	_, err := v.fetchAndCacheJWKS(context.Background(), srv.URL, srv.Client())
	if err == nil || !strings.Contains(err.Error(), "read JWKS response") {
		t.Fatalf("err = %v, want read JWKS response", err)
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.cache) != 0 {
		t.Errorf("cache holds %d entries after a failed fetch, want 0", len(v.cache))
	}
}

func TestFetchAndCacheJWKSRefusesErrorStatusWithBrokenBody(t *testing.T) {
	// The error body is cut short. The status error must still reach the
	// caller, and nothing may enter the cache.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("oops"))
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)
	_, err := v.fetchAndCacheJWKS(context.Background(), srv.URL, srv.Client())
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("err = %v, want HTTP 500", err)
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.cache) != 0 {
		t.Errorf("cache holds %d entries after a failed fetch, want 0", len(v.cache))
	}
}

func TestFetchAndCacheJWKSUsesCachedKeysWithoutRequest(t *testing.T) {
	key := generateTestECKey(t)
	srv, hits := newJWKSTLSServer(t, makeJWKSBody(t, &key.PublicKey, "kid-1"))

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)
	if _, err := v.fetchAndCacheJWKS(context.Background(), srv.URL, srv.Client()); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	v.mu.RLock()
	cached := v.cache[srv.URL]
	v.mu.RUnlock()
	// A client that always fails proves the second call does not use the network.
	failing := &http.Client{Transport: &errRoundTripper{err: http.ErrHandlerTimeout}}
	if _, err := v.fetchAndCacheJWKS(context.Background(), srv.URL, failing); err != nil {
		t.Fatalf("second fetch used the network: %v", err)
	}
	v.mu.RLock()
	after := v.cache[srv.URL]
	v.mu.RUnlock()
	if cached == nil || after != cached {
		t.Error("second fetch replaced the cache entry")
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("JWKS server hits = %d, want 1", got)
	}
}

func TestGetOrCreateKeyfuncCoalescesConcurrentFetches(t *testing.T) {
	key := generateTestECKey(t)
	srv, hits := newJWKSTLSServer(t, makeJWKSBody(t, &key.PublicKey, "kid-1"))

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			_, err := v.getOrCreateKeyfunc(context.Background(), srv.URL, srv.Client())
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("getOrCreateKeyfunc: %v", err)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Errorf("JWKS server hits = %d for %d concurrent callers, want 1", got, workers)
	}
}

// TestGetOrCreateKeyfuncReportsFetchFailureToEveryCaller checks that each of
// several concurrent callers gets the fetch error and no keyset, and that a
// failed fetch leaves nothing in the cache.
func TestGetOrCreateKeyfuncReportsFetchFailureToEveryCaller(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Go(func() {
			kf, err := v.getOrCreateKeyfunc(context.Background(), srv.URL, srv.Client())
			if kf != nil {
				errs <- http.ErrNotSupported
				return
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
			t.Errorf("err = %v, want HTTP 502 and no keyset", err)
		}
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.cache) != 0 {
		t.Errorf("cache holds %d entries after failed fetches, want 0", len(v.cache))
	}
}

func TestShouldRefetchJWKSAllowsUnknownURL(t *testing.T) {
	v := NewNVIDIAVerifier("", "")
	if !v.shouldRefetchJWKS("https://jwks.invalid/none") {
		t.Error("shouldRefetchJWKS = false for a URL with no cached entry, want true")
	}
}

func TestVerifyNVIDIAJWTRefusesWhenJWKSUnavailable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	key := generateTestECKey(t)
	token := makeTestJWT(t, key, "kid-1", "", "nras", time.Now().Add(time.Hour))

	v := NewNVIDIAVerifier("", srv.URL)
	t.Cleanup(v.Shutdown)
	res := v.verifyNVIDIAJWT(context.Background(), token, srv.URL, srv.Client())
	if res.SignatureErr == nil || !strings.Contains(res.SignatureErr.Error(), "JWKS initialization") ||
		!strings.Contains(res.SignatureErr.Error(), "HTTP 503") {
		t.Fatalf("SignatureErr = %v, want JWKS initialization with HTTP 503", res.SignatureErr)
	}
	if res.OverallResult || res.Algorithm != "" {
		t.Errorf("unverified token produced claims: %+v", res)
	}
}

func TestVerifyNVIDIAJWTRefusesWhenKeyRotationRefetchFails(t *testing.T) {
	// The first JWKS fetch succeeds but lacks the token's kid. The refetch
	// that follows fails. The token must stay refused.
	key := generateTestECKey(t)
	body := makeJWKSBody(t, &key.PublicKey, "old-kid")
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			_, _ = w.Write(body)
			return
		}
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	v := NewNVIDIAVerifier("", srv.URL)
	v.cooldown = 0 // allow an immediate refetch
	t.Cleanup(v.Shutdown)

	token := makeTestJWT(t, key, "new-kid", "", "nras", time.Now().Add(time.Hour))
	res := v.verifyNVIDIAJWT(context.Background(), token, srv.URL, srv.Client())
	if res.SignatureErr == nil || !strings.Contains(res.SignatureErr.Error(), "JWT signature verification failed") {
		t.Fatalf("SignatureErr = %v, want JWT signature verification failed", res.SignatureErr)
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("JWKS server hits = %d, want 2 (fetch and failed refetch)", got)
	}
}

func TestDecodeJWTPayloadRefusesMalformedTokens(t *testing.T) {
	tests := []struct {
		name  string
		token string
		want  string
	}{
		{"single part", "abc", "want at least 2"},
		{"payload not base64url", "a.***.c", "base64url decode payload"},
		{"payload not JSON", "a.bm90IGpzb24.c", "unmarshal payload JSON"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims, err := decodeJWTPayload(tt.token)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("claims = %v, err = %v, want %q", claims, err, tt.want)
			}
		})
	}
}
