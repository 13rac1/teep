package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/net/http2"
)

// A protocol reset after the complete POST body does not establish whether
// inference ran. Exercise the production encrypted request constructors and
// attempt loop, including net/http's version-dependent internal retry logic.
func TestAuthorizedProtocolErrorNeverReplays(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, name := range []string{"neardirect", "tinfoil_v3_cloud"} {
			t.Run(name, func(t *testing.T) { testConsumedProtocolError(t, authority, name) })
		}
	})
}

func testConsumedProtocolError(t *testing.T, authority *testtls.Authority, name string) {
	t.Helper()
	var consumed atomic.Int32
	upstream := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("HTTP/1.1 handler used")
	}), func(ts *httptest.Server) {
		ts.TLS.NextProtos = []string{"h2"}
		ts.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){"h2": func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
			testtls.ResetConsumedPosts(t, conn, &consumed, http2.ErrCodeProtocol)
		}}
	})
	defer upstream.Close()
	server := newTLSBindingTestServerHandle()
	server.authorizations = newAuthorizationStore(10, 2, time.Second)
	defer server.Close()
	route, err := provider.NewResolvedRoute(upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	prov := testCapabilityProvider(name)
	prov.BaseURL, prov.StaticRoute, prov.UsesTLSBinding, prov.E2EE = upstream.URL, route, true, true
	var signingKey string
	if name == "neardirect" {
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(private)
		signingKey = hex.EncodeToString(public)
		prov.Encryptor, prov.Preparer = neardirect.NewE2EE(), neardirect.NewPreparer("test")
	} else {
		private := authorizedTestKey(t)
		signingKey = hex.EncodeToString(private.PublicKey().Bytes())
		prov.Encryptor, prov.Preparer = tinfoil.NewE2EE(), tinfoil.NewPreparer("test")
	}
	key, err := route.AuthorizationKey(testCapabilityProvider(name), "model")
	if err != nil {
		t.Fatal(err)
	}
	fp := sha256.Sum256(upstream.Certificate().RawSubjectPublicKeyInfo)
	report := &attestation.VerificationReport{Provider: name, Model: "model", TLSAuthority: route.Authority(), TLSKeyFP: hex.EncodeToString(fp[:]), Factors: []attestation.FactorResult{{Name: attestation.FactorTEEReportData, Status: attestation.Pass}}}
	value, err := newAuthorization(key, report, signingKey, true, false, testKeyPolicy(key.ProviderName()))
	if err != nil {
		t.Fatal(err)
	}
	loadTestAuthorization(t, server.authorizations, key, value)
	input := &authorizedRequest{provider: prov, route: route, key: key, body: []byte(`{"model":"model","messages":[{"role":"user","content":"test"}]}`), path: "/v1/chat/completions", contentType: "application/json", endpoint: e2ee.EndpointChat}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	prepared, err := server.prepareAuthorizedRequest(ctx, input, value)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Request.GetBody != nil || prepared.Request.Header.Get("Idempotency-Key") != "" || prepared.Request.Header.Get("X-Idempotency-Key") != "" {
		t.Fatal("encrypted inference enables implicit replay")
	}
	cleanupAuthorized(prepared)
	result, err := server.authorizedRoundtrip(ctx, input)
	if result.upstream != nil {
		cleanupAuthorized(result.upstream)
	}
	if err == nil || consumed.Load() != 1 {
		t.Fatalf("consumed requests=%d error=%v", consumed.Load(), err)
	}
	if _, ok := server.authorizations.acquire(key); !ok {
		t.Fatal("protocol reset invalidated valid keys")
	}
}

type observeRelayRequest struct {
	http.RoundTripper
	t *testing.T
}

func (o observeRelayRequest) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodPost && req.GetBody != nil {
		o.t.Error("relay POST permits replay")
	}
	return o.RoundTripper.RoundTrip(req)
}

func TestVeniceRelayStreamRefusal(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		var consumed atomic.Int32
		ts := a.NewTLSServerWithConfig(t, http.NotFoundHandler(), func(ts *httptest.Server) {
			ts.TLS.NextProtos = []string{"h2"}
			ts.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) {
				testtls.ResetConsumedPosts(t, c, &consumed, http2.ErrCodeRefusedStream)
			}}
		})
		defer ts.Close()
		s, prov := newReportTestServer(t, keyAttester{newVeniceSigningKey(t)})

		prov.E2EE = true
		prov.Encryptor = venice.NewE2EE()
		prov.BaseURL = ts.URL
		bindTestEvidence(s, prov)
		base := s.upstreamClient.Transport
		s.upstreamClient.Transport = observeRelayRequest{base, t}
		defer func() { s.upstreamClient.Transport = base }()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := s.upstreamClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, rr := relayPublicationRequest(t, s, prov)
		if rr.status == "" || consumed.Load() != 1 {
			t.Errorf("status=%q consumed=%d", rr.status, consumed.Load())
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 3))
		if err != nil || string(body) != "ok" {
			t.Fatalf("unrelated stream did not finish: %v", err)
		}
	})
}
