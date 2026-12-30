package tlsct

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLogListHTTPFailureDiagnostics(t *testing.T) {
	t.Parallel()
	const marker = "untrusted-log-list-error"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, marker, http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	client := srv.Client()
	client.Transport = &loggingTransport{base: client.Transport, logger: logger}
	checker := &Checker{logListHTTP: client}
	list, err := checker.loadLogListWithRequest(func() (*http.Request, func(), error) {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
		return req, func() {}, err
	})
	if list != nil || err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatal("expected a failed log list fetch with HTTP 503")
	}
	if !strings.Contains(logs.String(), "status=503") || strings.Contains(logs.String(), marker) {
		t.Error("expected only status metadata for the log list response")
	}

	logs.Reset()
	outer := &loggingTransport{logger: logger, base: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, &ctVerificationError{err: err}
	})}
	req, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, http.NoBody)
	if reqErr != nil {
		t.Fatal(reqErr)
	}
	resp, outerErr := outer.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
		t.Fatal("unexpected response after CT failure")
	}
	if outerErr == nil || !strings.Contains(logs.String(), "http request failed") || !strings.Contains(logs.String(), "HTTP 503") {
		t.Fatal("expected the outer transport to report the CT failure and status")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(logs.String(), marker) {
		t.Error("CT failure exposed the log list response body")
	}
}
