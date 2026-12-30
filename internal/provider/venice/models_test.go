package venice_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/provider/venice"
)

const testModelsJSON = `{
	"data": [
		{
			"id": "e2ee-qwen3",
			"object": "model",
			"created": 1727966436,
			"owned_by": "venice.ai",
			"type": "text",
			"context_length": 131072,
			"model_spec": {
				"availableContextTokens": 131072,
				"capabilities": {"supportsE2EE": true, "supportsTeeAttestation": true},
				"description": "E2EE model",
				"name": "Qwen3"
			}
		},
		{
			"id": "tee-llama",
			"object": "model",
			"created": 1727966436,
			"owned_by": "venice.ai",
			"type": "text",
			"context_length": 65536,
			"model_spec": {
				"availableContextTokens": 65536,
				"capabilities": {"supportsE2EE": false, "supportsTeeAttestation": true},
				"description": "Llama TEE",
				"name": "Llama TEE"
			}
		},
		{
			"id": "plain-gpt",
			"object": "model",
			"created": 1727966436,
			"owned_by": "venice.ai",
			"type": "text",
			"context_length": 4096,
			"model_spec": {
				"availableContextTokens": 4096,
				"capabilities": {"supportsE2EE": false, "supportsTeeAttestation": false},
				"description": "Plain GPT",
				"name": "Plain GPT"
			}
		}
	]
}`

func TestModelLister_ListModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("request: %s %s", r.Method, r.URL.Path)
		if r.URL.Path != "/api/v1/models" {
			http.NotFound(w, r)
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "Bearer test-key" {
			t.Errorf("Authorization = %q, want %q", auth, "Bearer test-key")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(testModelsJSON))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, "test-key", srv.Client())
	models, err := lister.ListModels(context.Background())
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}

	t.Logf("got %d models (plain-gpt should be filtered)", len(models))
	if len(models) != 2 {
		t.Fatalf("got %d models, want 2", len(models))
	}

	// Verify full upstream fields are preserved.
	for _, raw := range models {
		var entry struct {
			ID      string `json:"id"`
			Created int64  `json:"created"`
			Object  string `json:"object"`
			OwnedBy string `json:"owned_by"`
			Type    string `json:"type"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			t.Fatalf("unmarshal model entry: %v", err)
		}
		t.Logf("  id=%q created=%d object=%q owned_by=%q type=%q", entry.ID, entry.Created, entry.Object, entry.OwnedBy, entry.Type)

		if entry.Object != "model" {
			t.Errorf("model %q: object = %q, want %q", entry.ID, entry.Object, "model")
		}
		if entry.OwnedBy != "venice.ai" {
			t.Errorf("model %q: owned_by = %q, want %q", entry.ID, entry.OwnedBy, "venice.ai")
		}
		if entry.Created != 1727966436 {
			t.Errorf("model %q: created = %d, want 1727966436", entry.ID, entry.Created)
		}
	}

	// Verify model_spec is preserved in raw JSON.
	var first struct {
		ModelSpec struct {
			AvailableContextTokens int `json:"availableContextTokens"`
		} `json:"model_spec"`
	}
	if err := json.Unmarshal(models[0], &first); err != nil {
		t.Fatalf("unmarshal first model_spec: %v", err)
	}
	t.Logf("  first model availableContextTokens=%d", first.ModelSpec.AvailableContextTokens)
	if first.ModelSpec.AvailableContextTokens != 131072 {
		t.Errorf("availableContextTokens = %d, want 131072", first.ModelSpec.AvailableContextTokens)
	}
}

func TestModelLister_EmptyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data": []}`))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, "test-key", srv.Client())
	models, err := lister.ListModels(context.Background())
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	t.Logf("got %d models", len(models))
	if len(models) != 0 {
		t.Errorf("got %d models, want 0", len(models))
	}
}

func TestModelLister_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`not json`))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, "test-key", srv.Client())
	_, err := lister.ListModels(context.Background())
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if !strings.Contains(err.Error(), "unmarshal") {
		t.Errorf("error %q does not mention unmarshal", err)
	}
}

func TestModelLister_CancelledContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, "test-key", srv.Client())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := lister.ListModels(ctx)
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestModelLister_HTTPErrorLongBody(t *testing.T) {
	const secretKey = "venice-secret-key"
	longBody := secretKey + "\n" + strings.Repeat("x", 500)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(longBody))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, secretKey, srv.Client())
	_, err := lister.ListModels(context.Background())
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for HTTP 502")
	}
	if !strings.Contains(err.Error(), "HTTP 502") {
		t.Errorf("error %q does not mention HTTP 502", err)
	}
	for _, forbidden := range []string{secretKey, "xxxx", "\n"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaked forbidden upstream text %q", err, forbidden)
		}
	}
}

func TestModelLister_HTTPError(t *testing.T) {
	const secretKey = "venice-secret-key-500"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("{\"error\":\"service unavailable " + secretKey + "\x1b[31m\"}"))
	}))
	defer srv.Close()

	lister := venice.NewModelLister(srv.URL, secretKey, srv.Client())
	_, err := lister.ListModels(context.Background())
	t.Logf("error: %v", err)
	if err == nil {
		t.Fatal("expected error for HTTP 500")
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Errorf("error %q does not mention HTTP 500", err)
	}
	for _, forbidden := range []string{secretKey, "service unavailable", "\x1b"} {
		if strings.Contains(err.Error(), forbidden) {
			t.Errorf("error %q leaked forbidden upstream text %q", err, forbidden)
		}
	}
}

func TestModelListerRejectsMalformedCatalog(t *testing.T) {
	const valid = `{"id":"valid","model_spec":{"capabilities":{"supportsE2EE":true}}}`
	for name, body := range map[string]string{
		"duplicate":       `{"data":[],"data":[` + valid + `]}`,
		"alias":           `{"Data":[` + valid + `]}`,
		"missing":         `{}`,
		"null":            `{"data":null}`,
		"null entry":      `{"data":[` + valid + `,null]}`,
		"invalid entry":   `{"data":[` + valid + `,{"id":42}]}`,
		"missing id":      `{"data":[` + valid + `,{}]}`,
		"duplicate id":    `{"data":[` + valid + `,` + valid + `]}`,
		"duplicate field": `{"data":[` + valid + `,{"id":"a","id":"b"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
			defer srv.Close()
			models, err := venice.NewModelLister(srv.URL, "test-key", srv.Client()).ListModels(t.Context())
			if err == nil || models != nil {
				t.Error("malformed catalog accepted or returned partial results")
			}
		})
	}

	t.Run("redirect without location leak", func(t *testing.T) {
		const secretKey = "venice-redirect-secret"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "https://[::1]:bad/redirect?k="+secretKey)
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()
		_, err := venice.NewModelLister(srv.URL, secretKey, srv.Client()).ListModels(t.Context())
		if err == nil || !strings.Contains(err.Error(), "HTTP 302 redirect") {
			t.Fatalf("err = %v, want HTTP 302 redirect", err)
		}
		if strings.Contains(err.Error(), secretKey) || strings.Contains(err.Error(), "[::1]:bad") {
			t.Fatalf("err leaked redirect Location: %v", err)
		}
	})
}
