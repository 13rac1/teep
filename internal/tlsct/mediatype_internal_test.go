package tlsct

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// The logged content type is the parsed media type only: parameters and
// values that do not parse or are long are not logged as sent.
func TestMediaTypeForLog(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":                                 "",
		"application/json":                 "application/json",
		"Text/Event-Stream; charset=utf-8": "text/event-stream",
		"application/json; secret=words":   "application/json",
		"my-secret-prompt":                 "other",
		"secret words in a header":         "other",
		"a/" + strings.Repeat("b", 62):     "a/" + strings.Repeat("b", 62),
		"a/" + strings.Repeat("b", 63):     "other",
		"a/" + strings.Repeat("b", 64):     "other",
	} {
		if got := mediaTypeForLog(in); got != want {
			t.Errorf("mediaTypeForLog(%q) = %q, want %q", in, got, want)
		}
	}
}

// loggingTransport.RoundTrip logs only the sanitized response media type,
// never upstream header parameters or slashless tokens.
func TestLoggingTransportMediaType(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, header, want, forbid string
	}{
		{"parameters stripped", "application/json; secret=upstream-prompt", "content_type=application/json", "upstream-prompt"},
		{"slashless token", "my-secret-token", "content_type=other", "my-secret-token"},
		{"malformed header", "secret words in a header", "content_type=other", "secret words"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			lt := &loggingTransport{
				base: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": {tc.header}},
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}),
				logger: logger,
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.test/v1/models", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := lt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip error: %v", err)
			}
			resp.Body.Close()

			logged := buf.String()
			if !strings.Contains(logged, tc.want) {
				t.Errorf("log lacks %q:\n%s", tc.want, logged)
			}
			if strings.Contains(logged, tc.forbid) {
				t.Errorf("log holds upstream header text %q:\n%s", tc.forbid, logged)
			}
		})
	}
}
