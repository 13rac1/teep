package proxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestNewConfiguresPhalaSessionClientFactory(t *testing.T) {
	const fixtureTLSKey = "dd7451eed78f36e8e230047e0e1e91955810f802fea052996fa83add370a00ce"
	fixtureBytes, err := os.ReadFile("../provider/aci/testdata/canonical_report.json")
	if err != nil {
		t.Fatal(err)
	}

	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var sessionHits atomic.Int32
		var fingerprint, serverHost string
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case aci.CanonicalPath:
				body := strings.ReplaceAll(string(fixtureBytes), fixtureTLSKey, fingerprint)
				body = strings.ReplaceAll(body, "tee.redpill.ai", serverHost)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(body))
			case aci.SessionsPath:
				sessionHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"sessions":[]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		u, err := url.Parse(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		serverHost = u.Hostname()
		fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
		fingerprint = hex.EncodeToString(fp[:])

		server, err := New(&config.Config{
			Offline: true,
			Providers: map[string]*config.Provider{
				"phalacloud": {Name: "phalacloud", BaseURL: ts.URL, APIKey: "test-key", E2EE: true},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()

		attester := server.providers["phalacloud"].Attester
		raw, err := attester.FetchAttestation(t.Context(), "test-model", attestation.NewNonce())
		if err != nil {
			t.Fatalf("FetchAttestation: %v", err)
		}
		if raw == nil || raw.ACISessions == nil {
			t.Fatal("expected ACISessions from FetchAttestation")
		}
		if sessionHits.Load() != 1 {
			t.Fatalf("session hits = %d, want 1", sessionHits.Load())
		}
		// Both /v1/aci/attestation and /v1/aci/sessions must be counted through attestFactory.
		if got := server.stats.httpRequests.Load(); got != 2 {
			t.Fatalf("server httpRequests = %d, want 2 (report + budgeted session client)", got)
		}

		// Closing server cancels authorizations.lifecycle, which must stop session client dials.
		server.Close()
		attester.(interface{ SetClient(*http.Client) }).SetClient(ts.Client())
		raw2, err := attester.FetchAttestation(t.Context(), "test-model", attestation.NewNonce())
		if err != nil {
			t.Fatalf("FetchAttestation after Close: %v", err)
		}
		if sessionHits.Load() != 1 {
			t.Fatalf("session client dialed after server.Close(): hits = %d", sessionHits.Load())
		}
		if raw2.ACISessions == nil {
			t.Fatal("expected failed session result after server.Close()")
		}
		audit := phalacloud.AuditSessions(t.Context(), phalacloud.SessionAuditor{Offline: true}, raw2)
		if audit == nil || !errors.Is(audit.Err, context.Canceled) {
			t.Fatalf("session audit after server.Close() = %+v, want context.Canceled", audit)
		}
	})
}
