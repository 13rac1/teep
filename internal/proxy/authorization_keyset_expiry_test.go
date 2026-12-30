package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// An authorization ends at its ACI/1 keyset not_after: until then a request
// acquires it without verification; from not_after on, no request acquires
// it, and concurrent requests share one new verification.
func TestAuthorizationEndsAtKeysetNotAfter(t *testing.T) {
	store := newAuthorizationStore(4, 2, time.Second)
	defer store.close()
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	store.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	setNow := func(at time.Time) {
		mu.Lock()
		defer mu.Unlock()
		now = at
	}
	notAfter := now.Add(time.Hour).Unix()
	key, candidate := testAuthorizationCandidate(t, "valid")
	candidate.report.BackendFormat = attestation.FormatACI1
	candidate.report.ACI = &attestation.ACIReportState{KeysetNotAfter: notAfter}
	first := loadTestAuthorization(t, store, key, candidate)

	setNow(time.Unix(notAfter-1, 0))
	if value, ok := store.acquire(key); !ok || value.generation != first.generation {
		t.Fatal("the authorization ended before its keyset not_after")
	}

	setNow(time.Unix(notAfter, 0))
	_, renewed := testAuthorizationCandidate(t, "valid")
	renewed.report.BackendFormat = attestation.FormatACI1
	renewed.report.ACI = &attestation.ACIReportState{KeysetNotAfter: notAfter + 3600}
	var verifications atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			value, _, err := store.load(t.Context(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
				verifications.Add(1)
				return authorizationVerification{candidate: renewed}, nil
			})
			if err != nil {
				t.Error(err)
				return
			}
			if value.generation == first.generation {
				t.Error("a request acquired the authorization at its keyset not_after")
			}
		})
	}
	wg.Wait()
	if n := verifications.Load(); n != 1 {
		t.Fatalf("verifications = %d, want one shared verification", n)
	}
}

// A verification whose keyset not_after has passed at publication, or that
// has no valid not_after, publishes nothing and fails the load with a
// message for its case.
func TestAuthorizationRefusesExpiredKeysetAtPublication(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		name     string
		notAfter int64
		want     string
	}{
		{"passed", now.Unix(), "passed before publication"},
		{"zero", 0, "has no valid not_after"},
		{"negative", -1, "has no valid not_after"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newAuthorizationStore(4, 2, time.Second)
			defer store.close()
			store.now = func() time.Time { return now }
			key, candidate := testAuthorizationCandidate(t, "valid")
			candidate.report.BackendFormat = attestation.FormatACI1
			candidate.report.ACI = &attestation.ACIReportState{KeysetNotAfter: tc.notAfter}
			_, _, err := store.load(t.Context(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
				return authorizationVerification{candidate: candidate}, nil
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("load error = %v, want %q", err, tc.want)
			}
			if store.has(key) {
				t.Fatal("an authorization with an expired keyset was published")
			}
		})
	}
}

// The diagnostic snapshots leave out an authorization past its keyset
// not_after, and do not remove it from the store.
func TestSnapshotsLeaveOutExpiredKeyset(t *testing.T) {
	store := newAuthorizationStore(4, 2, time.Second)
	defer store.close()
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	store.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	notAfter := now.Add(time.Hour).Unix()
	key, candidate := testAuthorizationCandidate(t, "valid")
	candidate.report.BackendFormat = attestation.FormatACI1
	candidate.report.ACI = &attestation.ACIReportState{KeysetNotAfter: notAfter}
	loadTestAuthorization(t, store, key, candidate)

	mu.Lock()
	now = time.Unix(notAfter-1, 0)
	mu.Unlock()
	if len(store.snapshots()) != 1 {
		t.Fatal("snapshots leave out a valid authorization")
	}
	if _, ok := store.reportSnapshot(key); !ok {
		t.Fatal("reportSnapshot leaves out a valid authorization")
	}

	mu.Lock()
	now = time.Unix(notAfter, 0)
	mu.Unlock()
	if n := len(store.snapshots()); n != 0 {
		t.Errorf("snapshots = %d at the keyset not_after, want none", n)
	}
	if _, ok := store.reportSnapshot(key); ok {
		t.Error("reportSnapshot shows an authorization at its keyset not_after")
	}
	store.mu.Lock()
	n := len(store.entries)
	store.mu.Unlock()
	if n != 1 {
		t.Errorf("entries = %d after the snapshots, want the store unchanged", n)
	}
}

type clockAdvancingPreparer struct {
	advance func()
}

func (p clockAdvancingPreparer) PrepareRequest(_ *http.Request, _ http.Header, _ *e2ee.ChutesE2EE, _ bool, _ string, _ provider.PreparationData) error {
	if p.advance != nil {
		p.advance()
	}
	return nil
}

func TestAuthorizedAttemptRefusesKeysetExpiredDuringPrep(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var upstreamHits atomic.Int32
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			upstreamHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()

		srv, err := New(&config.Config{
			ListenAddr: "127.0.0.1:0",
			Providers: map[string]*config.Provider{
				"phalacloud": {Name: "phalacloud", BaseURL: upstream.URL, APIKey: "test-key", E2EE: false},
			},
			AllowFail: attestation.KnownFactors,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)

		now := time.Unix(1_800_000_000, 0)
		var mu sync.Mutex
		srv.authorizations.now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}
		notAfter := now.Add(time.Minute).Unix()

		route, err := provider.NewResolvedRoute(upstream.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		prov := srv.ProviderByName("phalacloud")
		prov.StaticRoute, prov.ResolveRoute, prov.BaseURL = route, nil, route.BaseURL()
		// Advance the clock past not_after during request preparation (after authorization acquisition).
		prov.Preparer = clockAdvancingPreparer{advance: func() {
			mu.Lock()
			now = time.Unix(notAfter, 0)
			mu.Unlock()
		}}

		fp := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
		report := &attestation.VerificationReport{
			Provider:      prov.Name,
			Model:         "test-model",
			BackendFormat: attestation.FormatACI1,
			ACI: &attestation.ACIReportState{
				SessionIDs:     []string{strings.Repeat("b", 64)},
				KeysetDigest:   "sha256:" + strings.Repeat("a", 64),
				KeysetNotAfter: notAfter,
			},
			TLSAuthority: route.Authority(),
			TLSKeyFP:     hex.EncodeToString(fp[:]),
		}
		if err := srv.PutAuthorizationForTest(t.Context(), prov.Name, "test-model", route, report, ""); err != nil {
			t.Fatal(err)
		}

		key, err := route.AuthorizationKey(prov, "test-model")
		if err != nil {
			t.Fatal(err)
		}
		input := &authorizedRequest{
			provider:    prov,
			route:       route,
			key:         key,
			body:        []byte(`{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`),
			model:       "test-model",
			path:        "/v1/chat/completions",
			endpoint:    e2ee.EndpointChat,
			contentType: "application/json",
		}
		_, retry, err := srv.authorizedAttempt(t.Context(), input, nil)
		if err == nil || !strings.Contains(err.Error(), "expired before dispatch") || !retry {
			t.Fatalf("authorizedAttempt = (retry=%v, err=%v), want retryable expired-before-dispatch error", retry, err)
		}
		if got := upstreamHits.Load(); got != 0 {
			t.Fatalf("upstream received %d requests after keyset expired during prep, want 0", got)
		}
		if srv.authorizations.has(key) {
			t.Fatal("expired authorization was not evicted before dispatch")
		}
	})
}

func TestAuthorizedAttemptAllowsInFlightStreamPastKeysetNotAfter(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		now := time.Unix(1_800_000_000, 0)
		var mu sync.Mutex
		notAfter := now.Add(time.Minute).Unix()

		keysetDigest := "sha256:" + strings.Repeat("a", 64)
		upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Aci-Keyset-Digest", keysetDigest)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: first\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			// Advance the clock past not_after after the request was dispatched.
			mu.Lock()
			now = time.Unix(notAfter+1, 0)
			mu.Unlock()
			_, _ = w.Write([]byte("data: second\n\n"))
		}))
		defer upstream.Close()

		srv, err := New(&config.Config{
			ListenAddr: "127.0.0.1:0",
			Providers: map[string]*config.Provider{
				"phalacloud": {Name: "phalacloud", BaseURL: upstream.URL, APIKey: "test-key", E2EE: false},
			},
			AllowFail: attestation.KnownFactors,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(srv.Close)
		srv.authorizations.now = func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		route, err := provider.NewResolvedRoute(upstream.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		prov := srv.ProviderByName("phalacloud")
		prov.StaticRoute, prov.ResolveRoute, prov.BaseURL = route, nil, route.BaseURL()

		fp := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
		report := &attestation.VerificationReport{
			Provider:      prov.Name,
			Model:         "test-model",
			BackendFormat: attestation.FormatACI1,
			ACI: &attestation.ACIReportState{
				SessionIDs:     []string{strings.Repeat("b", 64)},
				KeysetDigest:   "sha256:" + strings.Repeat("a", 64),
				KeysetNotAfter: notAfter,
			},
			TLSAuthority: route.Authority(),
			TLSKeyFP:     hex.EncodeToString(fp[:]),
		}
		if err := srv.PutAuthorizationForTest(t.Context(), prov.Name, "test-model", route, report, ""); err != nil {
			t.Fatal(err)
		}

		key, err := route.AuthorizationKey(prov, "test-model")
		if err != nil {
			t.Fatal(err)
		}
		input := &authorizedRequest{
			provider:    prov,
			route:       route,
			key:         key,
			body:        []byte(`{"model":"test-model","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
			model:       "test-model",
			path:        "/v1/chat/completions",
			endpoint:    e2ee.EndpointChat,
			contentType: "application/json",
			stream:      true,
		}
		res, retry, err := srv.authorizedAttempt(t.Context(), input, nil)
		if err != nil || retry || res.upstream == nil || res.upstream.Resp == nil {
			t.Fatalf("authorizedAttempt = (retry=%v, err=%v), want in-flight stream to succeed", retry, err)
		}
		defer cleanupAuthorized(res.upstream)
		body, err := io.ReadAll(res.upstream.Resp.Body)
		if err != nil {
			t.Fatalf("reading in-flight stream after not_after: %v", err)
		}
		if string(body) != "data: first\n\ndata: second\n\n" {
			t.Fatalf("stream body = %q, want complete in-flight stream", string(body))
		}
	})
}
