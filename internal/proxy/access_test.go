package proxy

import (
	"bufio"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
)

func newAccessTestConfig(apiKey string, allowedHosts []string) *config.Config {
	return &config.Config{
		ListenAddr:   "127.0.0.1:8337",
		MaxConns:     100,
		APIKey:       apiKey,
		AllowedHosts: allowedHosts,
		Providers: map[string]*config.Provider{
			"venice": {
				Name:    "venice",
				BaseURL: "https://api.venice.ai",
				APIKey:  "provider-key-for-test",
				E2EE:    true,
			},
		},
	}
}

func TestNew_DefensiveLocalAccessValidation(t *testing.T) {
	t.Parallel()

	t.Run("invalid api key rejected", func(t *testing.T) {
		t.Parallel()
		cfg := newAccessTestConfig("bad key with space", nil)
		if _, err := New(cfg); err == nil {
			t.Fatal("New succeeded with invalid APIKey, want error")
		}
	})

	t.Run("non-nil empty allowed_hosts rejected", func(t *testing.T) {
		t.Parallel()
		cfg := newAccessTestConfig("", []string{})
		if _, err := New(cfg); err == nil {
			t.Fatal("New succeeded with empty non-nil AllowedHosts, want error")
		}
	})

	t.Run("invalid host in allowed_hosts rejected", func(t *testing.T) {
		t.Parallel()
		cfg := newAccessTestConfig("", []string{"https://localhost:8337"})
		if _, err := New(cfg); err == nil {
			t.Fatal("New succeeded with invalid host, want error")
		}
	})

	t.Run("post-New mutation of cfg.AllowedHosts does not affect server", func(t *testing.T) {
		t.Parallel()
		hosts := []string{"localhost:8337"}
		cfg := newAccessTestConfig("", hosts)
		s, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer s.Close()
		hosts[0] = "evil.example.com"

		req := httptest.NewRequest(http.MethodGet, "/health", http.NoBody)
		req.Host = "evil.example.com"
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("mutated host status = %d, want 403", rec.Code)
		}
	})
}

func TestHostAllowlist_AllRoutes(t *testing.T) {
	t.Parallel()

	cfg := newAccessTestConfig("", []string{"LOCALHOST:8337", "teep.example.com", "[::1]:8337"})
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/health"},
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/v1/"},
		{http.MethodGet, "/v1/models"},
		{http.MethodGet, "/v1/tee/report"},
		{http.MethodGet, "/explore"},
		{http.MethodPost, "/explore/attest"},
		{http.MethodPost, "/explore/infer"},
		{http.MethodPost, "/v1/chat/completions"},
		{http.MethodGet, "/unmatched-path"},
	}

	disallowedHosts := []string{
		"",
		"evil.example.com",
		"localhost",
		"localhost:9999",
		"teep.example.com:443",
		"teep.example.com:8337",
		"[::1]",
		"bad host",
	}

	for _, rt := range routes {
		for _, h := range disallowedHosts {
			req := httptest.NewRequest(rt.method, rt.path, http.NoBody)
			req.Host = h
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s Host=%q: status = %d, want 403", rt.method, rt.path, h, rec.Code)
			}
		}
	}

	allowedHosts := []string{
		"localhost:8337",
		"LOCALHOST:8337",
		"teep.example.com",
		"TEEP.EXAMPLE.COM",
		"[::1]:8337",
		"[0:0:0:0:0:0:0:1]:8337",
	}
	for _, h := range allowedHosts {
		req := httptest.NewRequest(http.MethodGet, "/health", http.NoBody)
		req.Host = h
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /health Host=%q: status = %d, want 200", h, rec.Code)
		}
	}
}

func TestAPIKey_InferenceEndpointsProtectedAndOthersOpen(t *testing.T) {
	t.Parallel()

	const localKey = "teep-local-secret-key"
	cfg := newAccessTestConfig(localKey, nil)
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	inferenceEndpoints := []string{
		"/v1/chat/completions",
		"/v1/embeddings",
		"/v1/audio/transcriptions",
		"/v1/images/generations",
		"/v1/rerank",
		"/v1/score",
		"/v1/completions",
		"/v1/privacy/classify",
		"/v1/privacy/redact",
		"/v1/images/edits",
		"/v1/responses",
		"/v1/audio/speech",
		"/explore/infer",
	}

	badAuthCases := []struct {
		name    string
		headers []string
	}{
		{"missing", nil},
		{"empty", []string{""}},
		{"no scheme", []string{localKey}},
		{"basic scheme", []string{"Basic " + localKey}},
		{"wrong key", []string{"Bearer wrong-key"}},
		{"trailing space", []string{"Bearer " + localKey + " "}},
		{"leading space before token", []string{"Bearer  " + localKey}},
		{"duplicate headers with one valid", []string{"Bearer " + localKey, "Bearer other"}},
	}

	for _, path := range inferenceEndpoints {
		for _, tc := range badAuthCases {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
			for _, hv := range tc.headers {
				req.Header.Add("Authorization", hv)
			}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("POST %s (%s): status = %d, want 401", path, tc.name, rec.Code)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
				t.Errorf("POST %s (%s): WWW-Authenticate = %q, want %q", path, tc.name, got, "Bearer")
			}
		}

		// Valid key with any Bearer scheme casing (RFC 7235 §2.1) passes
		// authentication (handler rejects malformed body with 400, not 401).
		for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{bad"))
			req.Header.Set("Authorization", scheme+" "+localKey)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code == http.StatusUnauthorized {
				t.Errorf("POST %s with valid %s key returned 401", path, scheme)
			}
		}
	}

	// Non-inference endpoints must remain accessible without the local API key.
	nonInference := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/health"},
		{http.MethodGet, "/metrics"},
		{http.MethodGet, "/v1/"},
		{http.MethodGet, "/v1/tee/report"},
		{http.MethodGet, "/explore"},
		{http.MethodPost, "/explore/attest"},
	}
	for _, rt := range nonInference {
		req := httptest.NewRequest(rt.method, rt.path, strings.NewReader("{bad"))
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code == http.StatusUnauthorized {
			t.Errorf("%s %s without API key returned 401, want non-401", rt.method, rt.path)
		}
	}
}

func TestHostAllowlist_HTTPStatus(t *testing.T) {
	t.Parallel()
	s, err := New(newAccessTestConfig("", []string{"localhost:8337"}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test-Handler", "teep")
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	// Write HTTP/1.1 directly because http.Client supplies a Host header.
	for _, tc := range []struct {
		name, header string
		want         int
		wantHandler  bool
	}{
		{"missing", "", http.StatusBadRequest, false},
		{"malformed", "Host: bad host\r\n", http.StatusBadRequest, false},
		{"unlisted", "Host: other.example\r\n", http.StatusForbidden, true},
		{"listed", "Host: localhost:8337\r\n", http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dialer := tls.Dialer{Config: server.Client().Transport.(*http.Transport).TLSClientConfig}
			conn, err := dialer.DialContext(t.Context(), "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(conn, "GET /health HTTP/1.1\r\n"+tc.header+"Connection: close\r\n\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if reached := resp.Header.Get("X-Test-Handler") == "teep"; reached != tc.wantHandler {
				t.Errorf("request reached teep = %t, want %t", reached, tc.wantHandler)
			}
			if resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestAccessControls_HostBeforeAPIKey(t *testing.T) {
	t.Parallel()
	const key = "local-key-123"
	s, err := New(newAccessTestConfig(key, []string{"localhost:8337"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, withKey := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "/explore/infer", http.NoBody)
		req.Host = "other.example"
		if withKey {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("withKey=%t: status = %d, want 403", withKey, rec.Code)
		}
	}
}

func TestAccessControls_ExploreInferLoopback(t *testing.T) {
	t.Parallel()
	const localKey = "local-key-123"
	s, err := New(newAccessTestConfig(localKey, []string{"localhost:8337"}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// The chat handler reports the missing path before it contacts the provider.
	s.providers["venice"].ChatPath = ""
	server := httptest.NewTLSServer(s)
	defer server.Close()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/explore/infer", strings.NewReader(`{"model":"venice:llama-3"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "localhost:8337"
	req.Header.Set("Authorization", "Bearer "+localKey)
	req.Header.Set("Content-Type", "application/json")
	result, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer result.Body.Close()
	if result.StatusCode != http.StatusOK {
		t.Fatalf("Explore status = %d, want 200", result.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(result.Body, 4096))
	if err != nil {
		t.Fatal(err)
	}
	var resp exploreInferResponse
	unknown, missing, err := jsonstrict.Unmarshal(body, &resp)
	if err != nil || len(unknown) > 0 || len(missing) > 0 {
		t.Fatalf("decode Explore response: %v, unknown %v, missing %v", err, unknown, missing)
	}
	if resp.Error != `HTTP 500: provider "venice" has no path configured for chat` {
		t.Fatal("expected the chat handler to report a missing endpoint path")
	}
}

func TestCrossOriginProtectionZeroValue(t *testing.T) {
	t.Parallel()
	var s Server
	req := httptest.NewRequest(http.MethodPost, "/explore/attest", http.NoBody)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	if s.checkCrossOrigin(rec, req) || rec.Code != http.StatusForbidden {
		t.Fatal("expected cross-site POST rejection without server initialization")
	}
}

func TestCrossOriginProtection(t *testing.T) {
	t.Parallel()

	// Even without api_key, cross-site browser POSTs are blocked on inference
	// and /explore/attest, while same-origin, non-browser, and GET requests pass.
	cfg := newAccessTestConfig("", []string{"127.0.0.1:8337", "localhost:8337"})
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(s.Close)

	blockedCases := []struct {
		name    string
		path    string
		headers map[string]string
	}{
		{
			name: "cross-site text/plain POST to chat/completions",
			path: "/v1/chat/completions",
			headers: map[string]string{
				"Content-Type":   "text/plain",
				"Origin":         "https://attacker.example",
				"Sec-Fetch-Site": "cross-site",
			},
		},
		{
			name: "cross-site text/plain POST to explore/attest",
			path: "/explore/attest",
			headers: map[string]string{
				"Content-Type":   "text/plain",
				"Origin":         "https://attacker.example",
				"Sec-Fetch-Site": "cross-site",
			},
		},
		{
			name: "foreign Origin without Sec-Fetch-Site (older browser)",
			path: "/explore/attest",
			headers: map[string]string{
				"Content-Type": "text/plain",
				"Origin":       "https://attacker.example",
			},
		},
	}
	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(`{"model":"venice:test"}`))
			req.Host = "127.0.0.1:8337"
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403", rec.Code)
			}
		})
	}

	t.Run("same-origin POST to explore/attest allowed past CSRF check", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/explore/attest", strings.NewReader("{bad"))
		req.Host = "127.0.0.1:8337"
		req.Header.Set("Origin", "http://127.0.0.1:8337")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400 (reaches handler)", rec.Code)
		}
	})

	t.Run("non-browser POST without browser headers allowed past CSRF check", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{bad"))
		req.Host = "127.0.0.1:8337"
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want 400 (reaches handler)", rec.Code)
		}
	})

	t.Run("cross-site GET /health allowed", func(t *testing.T) {
		t.Parallel()
		req := httptest.NewRequest(http.MethodGet, "/health", http.NoBody)
		req.Host = "127.0.0.1:8337"
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
	})
}

func TestAccessControls_Concurrent(t *testing.T) {
	t.Parallel()

	const localKey = "concurrent-secret-key"
	cfg := newAccessTestConfig(localKey, []string{"localhost:8337", "teep.internal"})
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer s.Close()

	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			switch n % 4 {
			case 0:
				req := httptest.NewRequest(http.MethodGet, "/health", http.NoBody)
				req.Host = "teep.internal"
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("health allowed host: got %d, want 200", rec.Code)
				}
			case 1:
				req := httptest.NewRequest(http.MethodGet, "/health", http.NoBody)
				req.Host = "evil.internal"
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusForbidden {
					t.Errorf("health disallowed host: got %d, want 403", rec.Code)
				}
			case 2:
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{bad"))
				req.Host = "localhost:8337"
				req.Header.Set("Authorization", "Bearer wrong")
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Errorf("chat bad key: got %d, want 401", rec.Code)
				}
			case 3:
				req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader("{bad"))
				req.Host = "localhost:8337"
				req.Header.Set("Authorization", "Bearer "+localKey)
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Errorf("chat valid key + bad body: got %d, want 400", rec.Code)
				}
			}
		}(i)
	}
	wg.Wait()
}
