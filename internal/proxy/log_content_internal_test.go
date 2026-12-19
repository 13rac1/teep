package proxy

import (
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

// A request to a path with no route logs a standard method name or "other",
// and the length of the path, never the path itself.
func TestUnmatchedRouteLogsNoClientText(t *testing.T) {
	s := newRoutedTestServer(t)
	for _, tc := range []struct{ method, want string }{
		{http.MethodGet, "method=GET"},
		{"SECRETVERB", "method=other"},
	} {
		logs := captureSlog(t, func() {
			s.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, "/v1/secret-words-in-path", http.NoBody))
		})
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
	s := newRoutedTestServer(t)
	rec := httptest.NewRecorder()
	logs := captureSlog(t, func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
			strings.NewReader(`{"model":"nope:secret-model","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Content-Type", "application/json")
		s.ServeHTTP(rec, req)
	})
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
