package provider_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/provider"
)

func TestFetchAttestationJSON_OK(t *testing.T) {
	want := []byte(`{"attestation":"data","nonce":"abc123"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("request: %s %s", r.Method, r.URL.Path)
		if r.Method != http.MethodGet {
			http.Error(w, "wrong method", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(want)
	}))
	defer srv.Close()

	got, err := provider.FetchAttestationJSON(context.Background(), srv.Client(), srv.URL+"/attest", "test-key", 1<<20)
	if err != nil {
		t.Fatalf("FetchAttestationJSON: %v", err)
	}
	t.Logf("response: %s", got)
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestFetchAttestationJSON_Non200(t *testing.T) {
	const secretKey = "sk-secret-attest-json-key"

	tests := []struct {
		name      string
		limit     int64
		body      string
		wantSub   string
		forbidSub []string
	}{
		{
			name:      "redacts echoed key and strips control runes",
			limit:     1 << 20,
			body:      "forbidden: " + secretKey + " not in allowlist\n\r\x1b",
			wantSub:   "****",
			forbidSub: []string{secretKey, "\n", "\r", "\x1b"},
		},
		{
			name:      "omits embedded json or ansi bracket when key is configured",
			limit:     1 << 20,
			body:      "forbidden: " + secretKey + "\x1b[31m",
			forbidSub: []string{secretKey, "31m", "\x1b"},
		},
		{
			name:      "omits undecoded json when key is configured",
			limit:     1 << 20,
			body:      `{"unexpected":"` + secretKey + `"}`,
			forbidSub: []string{secretKey, "unexpected"},
		},
		{
			name:      "omits oversize error body without truncating",
			limit:     1 << 20,
			body:      strings.Repeat("a", 64<<10) + secretKey,
			forbidSub: []string{secretKey, "aaaa"},
		},
		{
			name:      "respects caller limit smaller than 64 KiB",
			limit:     16,
			body:      strings.Repeat("b", 17),
			forbidSub: []string{"bbbb"},
		},
		{
			name:      "returns status only when limit is non-positive",
			limit:     0,
			body:      "forbidden " + secretKey,
			forbidSub: []string{secretKey, "forbidden"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			got, err := provider.FetchAttestationJSON(context.Background(), srv.Client(), srv.URL+"/attest", secretKey, tc.limit)
			if err == nil {
				t.Fatal("expected error for non-200 response")
			}
			if got != nil {
				t.Errorf("expected nil body on non-200, got %q", got)
			}
			if !strings.Contains(err.Error(), "HTTP 403") {
				t.Errorf("error should mention HTTP 403: %v", err)
			}
			if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("error %q does not contain %q", err, tc.wantSub)
			}
			for _, forbidden := range tc.forbidSub {
				if strings.Contains(err.Error(), forbidden) {
					t.Errorf("error %q leaked forbidden upstream text %q", err, forbidden)
				}
			}
		})
	}
}

func TestFetchAttestationJSON_NetworkError(t *testing.T) {
	// Start then immediately close a server so the port is guaranteed to
	// refuse connections (no port-in-use race, no system policy variation).
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := ts.URL
	ts.Close()

	_, err := provider.FetchAttestationJSON(context.Background(), ts.Client(), url+"/attest", "key", 1<<20)
	if err == nil {
		t.Fatal("expected error for network failure")
	}
	t.Logf("error: %v", err)
}

func TestFetchAttestationWithTLS_PlainHTTP(t *testing.T) {
	// Plain HTTP test server — peerSPKIHex should be empty.
	want := []byte(`{"attestation":"data"}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(want)
	}))
	defer srv.Close()

	body, spki, err := provider.FetchAttestationWithTLS(context.Background(), srv.Client(), srv.URL+"/attest", "key", 1<<20)
	if err != nil {
		t.Fatalf("FetchAttestationWithTLS: %v", err)
	}
	if !bytes.Equal(body, want) {
		t.Errorf("body = %q, want %q", body, want)
	}
	if spki != "" {
		t.Errorf("expected empty peerSPKIHex for plain HTTP, got %q", spki)
	}
}

func TestFetchAttestationWithTLS_TLSServer(t *testing.T) {
	// TLS test server — peerSPKIHex should be non-empty hex.
	want := []byte(`{"attestation":"data"}`)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(want)
	}))
	defer srv.Close()

	body, spki, err := provider.FetchAttestationWithTLS(context.Background(), srv.Client(), srv.URL+"/attest", "key", 1<<20)
	if err != nil {
		t.Fatalf("FetchAttestationWithTLS: %v", err)
	}
	if !bytes.Equal(body, want) {
		t.Errorf("body = %q, want %q", body, want)
	}
	if spki == "" {
		t.Fatal("expected non-empty peerSPKIHex for TLS server")
	}
	if len(spki) != 64 {
		t.Errorf("peerSPKIHex length = %d, want 64 (SHA-256 hex)", len(spki))
	}
}

func TestFetchAttestationWithTLS_Non200(t *testing.T) {
	const secretKey = "sk-secret-attest-tls-key"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("forbidden " + secretKey + "\n\r\x1b"))
	}))
	defer srv.Close()

	body, spki, err := provider.FetchAttestationWithTLS(context.Background(), srv.Client(), srv.URL+"/attest", secretKey, 1<<20)
	if err == nil {
		t.Fatal("expected error for non-200 response")
	}
	if body != nil || spki != "" {
		t.Errorf("expected nil body and empty spki on non-200, got body=%q spki=%q", body, spki)
	}
	if !strings.Contains(err.Error(), "HTTP 403") {
		t.Errorf("error should mention HTTP 403: %v", err)
	}
	if !strings.Contains(err.Error(), "****") {
		t.Errorf("error %q does not contain redacted placeholder %q", err, "****")
	}
	for _, forbidden := range []string{secretKey, "\n", "\r", "\x1b"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaked forbidden upstream text %q", err, forbidden)
		}
	}
}

func TestFetchAttestation_RejectsRedirectWithoutLocationLeak(t *testing.T) {
	const secretKey = "sk-secret-redirect-leak-key"
	const malformedLocation = "https://[::1]:bad/redirect?token=" + secretKey + "\t%zz"

	tests := []struct {
		name string
		call func(client *http.Client, url string) error
	}{
		{
			name: "FetchAttestationJSON",
			call: func(client *http.Client, u string) error {
				body, err := provider.FetchAttestationJSON(context.Background(), client, u, secretKey, 1<<20)
				if body != nil {
					t.Errorf("expected nil body on redirect, got %q", body)
				}
				return err
			},
		},
		{
			name: "FetchAttestationWithTLS",
			call: func(client *http.Client, u string) error {
				body, spki, err := provider.FetchAttestationWithTLS(context.Background(), client, u, secretKey, 1<<20)
				if body != nil || spki != "" {
					t.Errorf("expected nil body and empty spki on redirect, got body=%q spki=%q", body, spki)
				}
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("Location", malformedLocation)
				w.WriteHeader(http.StatusFound)
				_, _ = w.Write([]byte("redirect body " + secretKey))
			}))
			defer srv.Close()

			err := tc.call(srv.Client(), srv.URL+"/attest")
			if err == nil {
				t.Fatal("expected error for 302 redirect")
			}
			if hits.Load() != 1 {
				t.Errorf("request count = %d, want 1 (must not follow redirects)", hits.Load())
			}
			if !strings.Contains(err.Error(), "HTTP 302 redirect") {
				t.Errorf("error = %q, want HTTP 302 redirect", err)
			}
			for _, forbidden := range []string{secretKey, "[::1]:bad", "%zz", "redirect body", "Location"} {
				if strings.Contains(err.Error(), forbidden) {
					t.Errorf("error %q leaked forbidden content %q", err, forbidden)
				}
			}
		})
	}
}
