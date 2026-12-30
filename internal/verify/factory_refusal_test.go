package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestSessionClientFactory(t *testing.T) {
	base := &http.Client{Timeout: time.Second}
	identity, err := tlsct.NewTransportIdentity("session.example.com", strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string]*Options{
		"replay":        {replay: true},
		"captured E2EE": {CapturedE2EE: &attestation.E2EETestResult{}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := sessionClientFactory(opts, base)(identity)
			if err != nil || got != base {
				t.Fatalf("client = %p, %v; want the replay client", got, err)
			}
		})
	}

	t.Run("live client is recorded", func(t *testing.T) {
		state := &verificationCapture{}
		got, err := sessionClientFactory(&Options{capture: state}, base)(identity)
		if err != nil || got == nil || got == base {
			t.Fatalf("client = %p, %v; want a new pinned client", got, err)
		}
		if got.Timeout != config.AttestationTimeout {
			t.Fatalf("timeout = %v, want %v", got.Timeout, config.AttestationTimeout)
		}
		if state.sessions == nil || got.Transport != http.RoundTripper(state.sessions) {
			t.Fatal("session exchanges are not recorded")
		}
	})
	t.Run("live client without capture", func(t *testing.T) {
		got, err := sessionClientFactory(&Options{Offline: true}, base)(identity)
		if err != nil || got == nil || got == base {
			t.Fatalf("client = %p, %v; want a new pinned client", got, err)
		}
	})
	t.Run("identity is required", func(t *testing.T) {
		got, err := sessionClientFactory(&Options{}, base)(tlsct.TransportIdentity{})
		if got != nil || err == nil || !strings.Contains(err.Error(), "requires a transport identity") {
			t.Fatalf("client = %v, %v; want the identity error", got, err)
		}
	})
}

// The live client accepts the server with the attested key and refuses a
// server with another key before it sends the request.
func TestSessionClientFactoryPinsTheAttestedKey(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		requests := 0
		server := authority.NewTLSServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
		host, err := tlsct.HTTPSOriginAuthority(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		get := func(fingerprint string, opts *Options) error {
			t.Helper()
			identity, err := tlsct.NewTransportIdentity(host, fingerprint)
			if err != nil {
				t.Fatal(err)
			}
			client, err := sessionClientFactory(opts, nil)(identity)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			return err
		}
		sum := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
		attested := hex.EncodeToString(sum[:])
		for name, opts := range map[string]*Options{
			"no capture": {},
			"capture":    {capture: &verificationCapture{}},
		} {
			requests = 0
			if err := get(attested, opts); err != nil || requests != 1 {
				t.Errorf("%s: attested key: %d requests, error %v; want one request", name, requests, err)
			}
			err := get(strings.Repeat("ab", 32), opts)
			if _, ok := errors.AsType[*tlsct.SPKIMismatchError](err); !ok || requests != 1 {
				t.Errorf("%s: other key: %d requests, error %v; want a key mismatch and no request", name, requests-1, err)
			}
		}
	})
}
