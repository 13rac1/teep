package proxy

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/config"
)

func newRoutedTestServer(t *testing.T) *Server {
	t.Helper()
	server, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{
		"venice": {Name: "venice", Routes: localRoutes(), BaseURL: "https://venice.test", APIKey: "test-key"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	return server
}

func newRoutedTestServerWithLogs(t *testing.T) (*Server, *bytes.Buffer) {
	t.Helper()
	server := newRoutedTestServer(t)
	var buf bytes.Buffer
	server.logger = slog.New(slog.NewTextHandler(&buf, nil))
	return server, &buf
}

// A request to a path with no route logs a standard method name or "other",
// and logs the query-stripped path when it is a bounded printable non-space
// ASCII token, falling back to path_bytes for prose, control chars, or
// oversized paths.
func TestUnmatchedRouteLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	for _, tc := range []struct {
		name, method, target, wantMethod, wantPath string
		forbidden                                  []string
	}{
		{
			name:       "valid token path strips query params",
			method:     http.MethodGet,
			target:     "/v1/unknown-endpoint?api_key=secret-query-token",
			wantMethod: "method=GET",
			wantPath:   "path=/v1/unknown-endpoint",
			forbidden:  []string{"secret-query-token"},
		},
		{
			name:       "non-standard method and path with spaces fall back",
			method:     "SECRETVERB",
			target:     "/v1/secret%20prompt%20in%20path",
			wantMethod: "method=other",
			wantPath:   "path_bytes=25",
			forbidden:  []string{"secret", "SECRETVERB"},
		},
		{
			name:       "oversized path falls back to byte length",
			method:     http.MethodPost,
			target:     "/" + strings.Repeat("a", config.MaxLogMetadataTokenBytes),
			wantMethod: "method=POST",
			wantPath:   "path_bytes=129",
			forbidden:  []string{strings.Repeat("a", 32)},
		},
	} {
		buf.Reset()
		s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, tc.target, http.NoBody))
		logs := buf.String()
		if !strings.Contains(logs, "unmatched route") || !strings.Contains(logs, tc.wantMethod) || !strings.Contains(logs, tc.wantPath) {
			t.Errorf("%s: log lacks warning, %s, or %s:\n%s", tc.name, tc.wantMethod, tc.wantPath, logs)
		}
		for _, bad := range tc.forbidden {
			if strings.Contains(logs, bad) {
				t.Errorf("%s: log holds forbidden text %q:\n%s", tc.name, bad, logs)
			}
		}
	}
}

// An unrouted model token is logged when it is bounded printable non-space
// ASCII, while prose, control characters, or oversized values log byte length
// only.
func TestUnknownModelLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	for _, tc := range []struct {
		name, model, want string
		forbidden         string
	}{
		{
			name:  "printable token is logged",
			model: "nope:wrong-model",
			want:  `model=nope:wrong-model`,
		},
		{
			name:      "prose with spaces logs length only",
			model:     "secret user prompt text",
			want:      "unknown model (23 bytes)",
			forbidden: "secret user prompt",
		},
		{
			name:      "control characters log length only",
			model:     `bad\nmodel`,
			want:      "unknown model (9 bytes)",
			forbidden: "bad",
		},
		{
			name:      "oversized model logs length only",
			model:     strings.Repeat("m", config.MaxLogMetadataTokenBytes+1),
			want:      "unknown model (129 bytes)",
			forbidden: strings.Repeat("m", 32),
		},
	} {
		buf.Reset()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"`+tc.model+`","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
		logs := buf.String()
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", tc.name, rec.Code)
		}
		if !strings.Contains(logs, tc.want) {
			t.Errorf("%s: log lacks %q:\n%s", tc.name, tc.want, logs)
		}
		if tc.forbidden != "" && strings.Contains(logs, tc.forbidden) {
			t.Errorf("%s: log holds forbidden model text %q:\n%s", tc.name, tc.forbidden, logs)
		}
	}
}

// Host allowlist warnings log the validated normalized Host and query-stripped
// path token; invalid Host headers and non-token paths are not echoed.
func TestCheckHostLogsNoClientText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, host, target, wantMsg, wantPath, extraAttr string
		forbidden                                        []string
	}{
		{
			name:      "disallowed valid host logs normalized host and token path",
			host:      "Other-Host.Example:8080",
			target:    "/v1/responses?token=secret-q",
			wantMsg:   "host not in allowlist",
			wantPath:  "path=/v1/responses",
			extraAttr: "host=other-host.example:8080",
			forbidden: []string{"secret-q", "SECRETVERB"},
		},
		{
			name:      "invalid host omits raw host and non-token path",
			host:      "secret[bad",
			target:    "/v1/secret%20path",
			wantMsg:   "invalid host header",
			wantPath:  "path_bytes=15",
			forbidden: []string{"secret", "SECRETVERB"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server, err := New(&config.Config{
				Offline:      true,
				AllowedHosts: []string{"allowed.test"},
				Providers: map[string]*config.Provider{
					"venice": {Name: "venice", Routes: localRoutes(), BaseURL: "https://venice.test", APIKey: "test-key"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Close)
			var buf bytes.Buffer
			server.logger = slog.New(slog.NewTextHandler(&buf, nil))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest("SECRETVERB", tc.target, http.NoBody)
			req.Host = tc.host
			server.ServeHTTP(rec, req)
			logs := buf.String()
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if !strings.Contains(logs, tc.wantMsg) || !strings.Contains(logs, "method=other") || !strings.Contains(logs, tc.wantPath) {
				t.Errorf("log lacks expected warning metadata:\n%s", logs)
			}
			if tc.extraAttr != "" && !strings.Contains(logs, tc.extraAttr) {
				t.Errorf("log lacks %s:\n%s", tc.extraAttr, logs)
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(logs, bad) {
					t.Errorf("log holds forbidden text %q:\n%s", bad, logs)
				}
			}
		})
	}
}

// Cross-origin warnings log a standard method or "other" and the
// query-stripped path token, falling back to path_bytes for non-token paths.
func TestCheckCrossOriginLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	for _, tc := range []struct {
		name, target, wantPath string
		forbidden              []string
	}{
		{
			name:      "token path strips query params",
			target:    "/v1/chat/completions?key=secret-query",
			wantPath:  "path=/v1/chat/completions",
			forbidden: []string{"secret-query", "SECRETVERB"},
		},
		{
			name:      "non-token path logs length only",
			target:    "/v1/secret%20words%20in%20path",
			wantPath:  "path_bytes=24",
			forbidden: []string{"secret", "SECRETVERB"},
		},
	} {
		buf.Reset()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("SECRETVERB", tc.target, http.NoBody)
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		s.ServeHTTP(rec, req)
		logs := buf.String()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403", tc.name, rec.Code)
		}
		if !strings.Contains(logs, "cross-origin state-changing request") || !strings.Contains(logs, "method=other") || !strings.Contains(logs, tc.wantPath) {
			t.Errorf("%s: log lacks expected cross-origin warning metadata:\n%s", tc.name, logs)
		}
		for _, bad := range tc.forbidden {
			if strings.Contains(logs, bad) {
				t.Errorf("%s: log holds forbidden text %q:\n%s", tc.name, bad, logs)
			}
		}
	}
}

// A non-multipart Content-Type or malformed multipart body sent to a multipart
// endpoint does not echo client header or body text into logs.
func TestMultipartParseErrorLogsNoClientText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, contentType, body, secret, wantMsg string
	}{
		{
			name:        "non-multipart content-type",
			contentType: "text/plain; secret-header-text",
			body:        "body",
			secret:      "secret-header-text",
			wantMsg:     "not multipart content-type",
		},
		{
			name:        "malformed multipart part header during parse",
			contentType: "multipart/form-data; boundary=abc",
			body:        "--abc\r\nsecret-audio-prompt-line\r\n\r\n\r\n--abc--\r\n",
			secret:      "secret-audio-prompt-line",
			wantMsg:     "invalid multipart body",
		},
		{
			name:        "malformed second part header during parse",
			contentType: "multipart/form-data; boundary=abc",
			body:        "--abc\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nvenice:whisper\r\n--abc\r\nsecret-part2-line\r\n\r\n\r\n--abc--\r\n",
			secret:      "secret-part2-line",
			wantMsg:     "invalid multipart body",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, buf := newRoutedTestServerWithLogs(t)
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/v1/audio/transcriptions", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			s.ServeHTTP(rec, req)
			logs := buf.String()
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", rec.Code)
			}
			if !strings.Contains(logs, tc.wantMsg) {
				t.Errorf("log lacks %q:\n%s", tc.wantMsg, logs)
			}
			if strings.Contains(logs, tc.secret) {
				t.Errorf("log holds client text %q:\n%s", tc.secret, logs)
			}
		})
	}
}

// requireAPIKey logs through s.log(), logMethod, and logPathAttr so even if a
// non-static route is ever wrapped, non-standard methods, query params, and
// non-token paths are never logged verbatim.
func TestRequireAPIKeyLogsSanitizedMetadata(t *testing.T) {
	t.Parallel()
	server, err := New(&config.Config{
		Offline: true,
		APIKey:  "local-proxy-secret-key",
		Providers: map[string]*config.Provider{
			"venice": {Name: "venice", Routes: localRoutes(), BaseURL: "https://venice.test", APIKey: "test-key"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	var buf bytes.Buffer
	server.logger = slog.New(slog.NewTextHandler(&buf, nil))

	handler := server.requireAPIKey(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	for _, tc := range []struct {
		name, method, target, wantMethod, wantPath string
		forbidden                                  []string
	}{
		{
			name:       "valid token path strips query params",
			method:     http.MethodPost,
			target:     "/v1/chat/completions?key=secret-query",
			wantMethod: "method=POST",
			wantPath:   "path=/v1/chat/completions",
			forbidden:  []string{"secret-query"},
		},
		{
			name:       "non-standard method and non-token path fall back",
			method:     "SECRETVERB",
			target:     "/v1/secret%20path",
			wantMethod: "method=other",
			wantPath:   "path_bytes=15",
			forbidden:  []string{"secret", "SECRETVERB"},
		},
	} {
		buf.Reset()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.target, http.NoBody)
		handler(rec, req)
		logs := buf.String()
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", tc.name, rec.Code)
		}
		if !strings.Contains(logs, "blocked request: unauthorized") || !strings.Contains(logs, tc.wantMethod) || !strings.Contains(logs, tc.wantPath) {
			t.Errorf("%s: log lacks expected unauthorized metadata:\n%s", tc.name, logs)
		}
		for _, bad := range tc.forbidden {
			if strings.Contains(logs, bad) {
				t.Errorf("%s: log holds forbidden text %q:\n%s", tc.name, bad, logs)
			}
		}
	}
}
