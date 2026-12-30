package chutes_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/provider/chutes"
)

func modelsServer(t *testing.T, models []map[string]string) *httptest.Server {
	t.Helper()
	data := make([]map[string]any, len(models))
	for i, m := range models {
		data[i] = map[string]any{
			"id":       m["id"],
			"chute_id": m["chute_id"],
			"object":   "model",
		}
	}
	body, err := json.Marshal(map[string]any{"object": "list", "data": data})
	if err != nil {
		t.Fatalf("marshal models: %v", err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	}))
}

func TestModelResolver_UUID_Passthrough(t *testing.T) {
	// A UUID should pass through without any HTTP call.
	r := chutes.NewModelResolver("http://should-not-be-called", "key", http.DefaultClient)
	got, err := r.Resolve(context.Background(), "0df3133d-c477-56d2-b4db-f2093bb150a1")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got != "0df3133d-c477-56d2-b4db-f2093bb150a1" {
		t.Errorf("got %q, want UUID unchanged", got)
	}
}

func TestModelResolver_ResolvesName(t *testing.T) {
	srv := modelsServer(t, []map[string]string{
		{"id": "deepseek-ai/DeepSeek-V3-0324-TEE", "chute_id": "0df3133d-c477-56d2-b4db-f2093bb150a1"},
		{"id": "Qwen/Qwen3-32B-TEE", "chute_id": "ac059e33-eb27-541c-b9a9-24b214036475"},
	})
	defer srv.Close()

	r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())
	got, err := r.Resolve(context.Background(), "deepseek-ai/DeepSeek-V3-0324-TEE")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if got != "0df3133d-c477-56d2-b4db-f2093bb150a1" {
		t.Errorf("got %q, want 0df3133d-c477-56d2-b4db-f2093bb150a1", got)
	}

	// Second model
	got, err = r.Resolve(context.Background(), "Qwen/Qwen3-32B-TEE")
	if err != nil {
		t.Fatalf("Resolve Qwen: %v", err)
	}
	if got != "ac059e33-eb27-541c-b9a9-24b214036475" {
		t.Errorf("got %q, want ac059e33-eb27-541c-b9a9-24b214036475", got)
	}
}

func TestModelResolver_UnknownModel(t *testing.T) {
	srv := modelsServer(t, []map[string]string{
		{"id": "deepseek-ai/DeepSeek-V3-0324-TEE", "chute_id": "0df3133d-c477-56d2-b4db-f2093bb150a1"},
	})
	defer srv.Close()

	r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())
	_, err := r.Resolve(context.Background(), "nonexistent/model")
	if err == nil {
		t.Fatal("expected error for unknown model")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("error should mention not found, got: %v", err)
	}
}

func TestModelResolver_CachesResults(t *testing.T) {
	var callCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"id": "model-a", "chute_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
			},
		})
	}))
	defer srv.Close()

	r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())

	// First call should fetch.
	_, err := r.Resolve(context.Background(), "model-a")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	// Second call should use cache.
	_, err = r.Resolve(context.Background(), "model-a")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	if callCount.Load() != 1 {
		t.Errorf("expected 1 HTTP call (cache hit), got %d", callCount.Load())
	}
}

func TestModelResolver_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())
	_, err := r.Resolve(context.Background(), "some-model")
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should mention HTTP 500, got: %v", err)
	}
}

func TestModelResolver_SendsAuthHeader(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{"id": "m", "chute_id": "11111111-2222-3333-4444-555555555555"},
			},
		})
	}))
	defer srv.Close()

	r := chutes.NewModelResolver(srv.URL, "sk-secret-key", srv.Client())
	_, _ = r.Resolve(context.Background(), "m")

	if gotAuth != "Bearer sk-secret-key" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer sk-secret-key")
	}
}

func TestLooksLikeUUID(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"0df3133d-c477-56d2-b4db-f2093bb150a1", true},
		{"ac059e33-eb27-541c-b9a9-24b214036475", true},
		{"AC059E33-EB27-541C-B9A9-24B214036475", true}, // uppercase
		{"deepseek-ai/DeepSeek-V3-0324-TEE", false},
		{"Qwen/Qwen3-32B-TEE", false},
		{"default", false},
		{"", false},
		{"not-a-uuid-at-all", false},
		{"0df3133d-c477-56d2-b4db-f2093bb150a", false},   // too short
		{"0df3133d-c477-56d2-b4db-f2093bb150a1x", false}, // too long
		{"0df3133dc477-56-d2-b4db-f2093bb150a1", false},  // 12-2-2-4-12 wrong segment lengths
		{"0df3133d-c47756-d2-b4db-f2093bb150a1", false},  // 8-6-2-4-12 wrong segment lengths
		{"--------0df3133dc47756d2b4dbf2093bb1", false},  // leading dashes
	}

	for _, tt := range tests {
		got := chutes.LooksLikeUUID(tt.input)
		if got != tt.want {
			t.Errorf("LooksLikeUUID(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestLooksLikeUUID_WrongDashCount(t *testing.T) {
	// 36 chars but only 3 dashes → wrong number of parts.
	// Format: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx---x (3 dashes, len=36)
	s := "0df3133dc47756d2b4dbf2093bb150a1---" // len=36, 4 parts when split by "-"
	if chutes.LooksLikeUUID(s) {
		t.Errorf("LooksLikeUUID(%q) = true, want false (wrong dash count)", s)
	}
}

func TestLooksLikeUUID_NonHexChar(t *testing.T) {
	// Valid UUID structure (length 36, 5 parts) but with a non-hex character.
	// Replace one digit with 'g' (outside hex range).
	s := "0df3133d-c477-56d2-b4db-f2093bb150g1"
	if chutes.LooksLikeUUID(s) {
		t.Errorf("LooksLikeUUID(%q) = true, want false (non-hex char)", s)
	}
}

func TestModelResolver_RejectsMalformedCatalogAndRedirect(t *testing.T) {
	for name, body := range map[string]string{
		"null data":            `{"data":null}`,
		"missing data":         `{}`,
		"null entry":           `{"data":[null]}`,
		"empty id":             `{"data":[{"id":"","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1"}]}`,
		"padded id":            `{"data":[{"id":" m1 ","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1"}]}`,
		"duplicate id":         `{"data":[{"id":"m1","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1"},{"id":"m1","chute_id":"ac059e33-eb27-541c-b9a9-24b214036475"}]}`,
		"duplicate key":        `{"data":[{"id":"m1","id":"m2","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1"}]}`,
		"case-fold key":        `{"data":[{"ID":"m1","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1"}]}`,
		"tee missing chute_id": `{"data":[{"id":"m1","confidential_compute":true}]}`,
		"padded chute_id":      `{"data":[{"id":"m1","chute_id":" 0df3133d-c477-56d2-b4db-f2093bb150a1 "}]}`,
		"malformed chute_id":   `{"data":[{"id":"m1","chute_id":"../admin","confidential_compute":true}]}`,
		"short chute_id":       `{"data":[{"id":"m1","chute_id":"aaaa-bbbb-cccc","confidential_compute":true}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			}))
			defer srv.Close()
			r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())
			if _, err := r.Resolve(context.Background(), "m1"); err == nil {
				t.Fatalf("Resolve accepted malformed catalog %q", name)
			}
			l := chutes.NewModelLister(srv.URL, "test-key", srv.Client())
			if _, err := l.ListModels(context.Background()); err == nil {
				t.Fatalf("ListModels accepted malformed catalog %q", name)
			}
		})
	}

	t.Run("redirect without location leak", func(t *testing.T) {
		const secretKey = "cpk-resolver-redirect-secret"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://[::1]:bad/redirect?k="+secretKey)
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()
		r := chutes.NewModelResolver(srv.URL, secretKey, srv.Client())
		_, err := r.Resolve(context.Background(), "m1")
		if err == nil || !strings.Contains(err.Error(), "HTTP 302 redirect") {
			t.Fatalf("err = %v, want HTTP 302 redirect", err)
		}
		if strings.Contains(err.Error(), secretKey) || strings.Contains(err.Error(), "[::1]:bad") {
			t.Fatalf("err leaked redirect Location: %v", err)
		}
	})
}

func TestModelResolver_CallerCancelDoesNotAbortPeerRefresh(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unlock := func() { releaseOnce.Do(func() { close(release) }) }
	var fetches atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fetches.Add(1) == 1 {
			close(started)
			<-release
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"model-tee","chute_id":"0df3133d-c477-56d2-b4db-f2093bb150a1","confidential_compute":true}]}`))
	}))
	defer srv.Close()
	defer unlock()

	r := chutes.NewModelResolver(srv.URL, "test-key", srv.Client())

	ctx1, cancel1 := context.WithCancel(context.Background())
	err1Ch := make(chan error, 1)
	go func() {
		_, err := r.Resolve(ctx1, "model-tee")
		err1Ch <- err
	}()

	<-started
	id2Ch := make(chan string, 1)
	err2Ch := make(chan error, 1)
	go func() {
		id, err := r.Resolve(context.Background(), "model-tee")
		id2Ch <- id
		err2Ch <- err
	}()

	// Give caller 2 time to join singleflight, then cancel caller 1.
	time.Sleep(25 * time.Millisecond)
	cancel1()

	if err := <-err1Ch; !errors.Is(err, context.Canceled) {
		t.Fatalf("caller 1 err = %v, want context.Canceled", err)
	}
	unlock()

	if err := <-err2Ch; err != nil {
		t.Fatalf("caller 2 failed after caller 1 canceled: %v", err)
	}
	if id := <-id2Ch; id != "0df3133d-c477-56d2-b4db-f2093bb150a1" {
		t.Fatalf("caller 2 id = %q, want 0df3133d-c477-56d2-b4db-f2093bb150a1", id)
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 shared refresh", got)
	}
}
