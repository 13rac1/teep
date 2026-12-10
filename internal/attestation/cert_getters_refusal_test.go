package attestation

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// certGetter adapts the SEV and TDX certificate getters to one signature.
type certGetter struct {
	name string
	get  func(ctx context.Context, client *http.Client, target string) (body []byte, header map[string][]string, err error)
}

func certGetters() []certGetter {
	return []certGetter{
		{"SEV", func(ctx context.Context, c *http.Client, target string) ([]byte, map[string][]string, error) {
			body, err := (&sevClientHTTPSGetter{client: c}).GetContext(ctx, target)
			return body, nil, err
		}},
		{"TDX", func(ctx context.Context, c *http.Client, target string) ([]byte, map[string][]string, error) {
			header, body, err := (&clientHTTPSGetter{client: c}).GetContext(ctx, target)
			return body, header, err
		}},
	}
}

// TestCertGettersRefuseBadRequestsAndResponses checks that both certificate
// getters return no body and no header for a URL that cannot form a request,
// a body that ends early and a non-success status.
func TestCertGettersRefuseBadRequestsAndResponses(t *testing.T) {
	for _, g := range certGetters() {
		t.Run(g.name+" invalid URL", func(t *testing.T) {
			body, header, err := g.get(context.Background(), http.DefaultClient, "https://kds.invalid\x7f")
			if _, ok := errors.AsType[*url.Error](err); !ok {
				t.Fatalf("err = %v, want a *url.Error", err)
			}
			requireNoResult(t, body, header)
		})

		t.Run(g.name+" truncated body", func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				truncatedBody(w, "partial")
			}))
			defer srv.Close()
			body, header, err := g.get(context.Background(), srv.Client(), srv.URL)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
			}
			requireNoResult(t, body, header)
		})

		t.Run(g.name+" status", func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "gone", http.StatusServiceUnavailable)
			}))
			defer srv.Close()
			body, header, err := g.get(context.Background(), srv.Client(), srv.URL)
			if err == nil || !strings.Contains(err.Error(), srv.URL) || !strings.Contains(err.Error(), "status code received 503") {
				t.Fatalf("err = %v, want the URL and status code received 503", err)
			}
			var statusErr *SEVCertStatusError
			if g.name == "SEV" && (!errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusServiceUnavailable) {
				t.Fatalf("err = %v, want *SEVCertStatusError with status 503", err)
			}
			requireNoResult(t, body, header)
		})
	}
}

func requireNoResult(t *testing.T, body []byte, header map[string][]string) {
	t.Helper()
	if body != nil || header != nil {
		t.Errorf("body = %q, header = %v, want nil on error", body, header)
	}
}

// TestSEVCertGetterRefusesOversizedBody checks that the SEV certificate getter
// accepts a body of exactly maxCertResponseSize bytes and refuses one byte more.
func TestSEVCertGetterRefusesOversizedBody(t *testing.T) {
	for _, tc := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{"at limit", maxCertResponseSize, false},
		{"over limit", maxCertResponseSize + 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(strings.Repeat("a", tc.size)))
			}))
			defer srv.Close()
			body, err := (&sevClientHTTPSGetter{client: srv.Client()}).GetContext(context.Background(), srv.URL)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "KDS response body exceeds") || body != nil {
					t.Fatalf("body %d bytes, err = %v; want no body and a size error", len(body), err)
				}
				return
			}
			if err != nil || len(body) != tc.size {
				t.Fatalf("body %d bytes, err = %v; want %d bytes and no error", len(body), err, tc.size)
			}
		})
	}
}
