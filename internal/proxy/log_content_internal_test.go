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
		"venice": {Name: "venice", BaseURL: "https://venice.test", APIKey: "test-key"},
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
// and the length of the path, never the path itself.
func TestUnmatchedRouteLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	for _, tc := range []struct{ method, want string }{
		{http.MethodGet, "method=GET"},
		{"SECRETVERB", "method=other"},
	} {
		buf.Reset()
		s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, "/v1/secret-words-in-path", http.NoBody))
		logs := buf.String()
		if !strings.Contains(logs, "unmatched route") || !strings.Contains(logs, tc.want) || !strings.Contains(logs, "path_bytes=24") {
			t.Errorf("%s: log lacks the warning, %s or path_bytes=24:\n%s", tc.method, tc.want, logs)
		}
		if strings.Contains(logs, "secret") || strings.Contains(logs, "SECRETVERB") {
			t.Errorf("%s: log holds client text:\n%s", tc.method, logs)
		}
	}
}

// A model string that routes to no provider is logged by its length only.
func TestUnknownModelLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		strings.NewReader(`{"model":"nope:secret-model","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	s.ServeHTTP(rec, req)
	logs := buf.String()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if !strings.Contains(logs, "unknown model (17 bytes)") {
		t.Errorf("log lacks the model length:\n%s", logs)
	}
	if strings.Contains(logs, "secret-model") {
		t.Errorf("log holds the client's model string:\n%s", logs)
	}
}

// Host allowlist and invalid-host warnings run before route matching, so they
// log only a standard method or "other", path length, and host length.
func TestCheckHostLogsNoClientText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, host, wantMsg, extraAttr string
	}{
		{"disallowed", "secret-host.example:8080", "host not in allowlist", "host_bytes=24"},
		{"invalid", "secret[bad", "invalid host header", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			server, err := New(&config.Config{
				Offline:      true,
				AllowedHosts: []string{"allowed.test"},
				Providers: map[string]*config.Provider{
					"venice": {Name: "venice", BaseURL: "https://venice.test", APIKey: "test-key"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(server.Close)
			var buf bytes.Buffer
			server.logger = slog.New(slog.NewTextHandler(&buf, nil))

			rec := httptest.NewRecorder()
			req := httptest.NewRequest("SECRETVERB", "/v1/secret-words-in-path", http.NoBody)
			req.Host = tc.host
			server.ServeHTTP(rec, req)
			logs := buf.String()
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", rec.Code)
			}
			if !strings.Contains(logs, tc.wantMsg) || !strings.Contains(logs, "method=other") || !strings.Contains(logs, "path_bytes=24") {
				t.Errorf("log lacks expected warning metadata:\n%s", logs)
			}
			if tc.extraAttr != "" && !strings.Contains(logs, tc.extraAttr) {
				t.Errorf("log lacks %s:\n%s", tc.extraAttr, logs)
			}
			if strings.Contains(logs, "secret") || strings.Contains(logs, "SECRETVERB") {
				t.Errorf("log holds client text:\n%s", logs)
			}
		})
	}
}

// Cross-origin warnings run before route matching, so they log only a standard
// method or "other" and the path length.
func TestCheckCrossOriginLogsNoClientText(t *testing.T) {
	t.Parallel()
	s, buf := newRoutedTestServerWithLogs(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("SECRETVERB", "/v1/secret-words-in-path", http.NoBody)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	s.ServeHTTP(rec, req)
	logs := buf.String()
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if !strings.Contains(logs, "cross-origin state-changing request") || !strings.Contains(logs, "method=other") || !strings.Contains(logs, "path_bytes=24") {
		t.Errorf("log lacks expected cross-origin warning metadata:\n%s", logs)
	}
	if strings.Contains(logs, "secret") || strings.Contains(logs, "SECRETVERB") {
		t.Errorf("log holds client text:\n%s", logs)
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
			body:        "--abc\r\nsecret-audio-prompt-line\r\n\r\n",
			secret:      "secret-audio-prompt-line",
			wantMsg:     "invalid multipart body",
		},
		{
			name:        "malformed second part header during rewrite",
			contentType: "multipart/form-data; boundary=abc",
			body:        "--abc\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nvenice:whisper\r\n--abc\r\nsecret-part2-line\r\n\r\n",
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
