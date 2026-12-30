package proxy_test

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
)

// --------------------------------------------------------------------------
// NearDirect embeddings integration
// --------------------------------------------------------------------------

func nearDirectEmbeddingsModel() string {
	if m := os.Getenv("NEARAI_EMBEDDING_MODEL"); m != "" {
		if strings.HasPrefix(m, "neardirect:") {
			return m
		}
		return "neardirect:" + m
	}
	return "neardirect:Qwen/Qwen3-Embedding-0.6B"
}

func TestNearDirectEmbeddingsModel_PrefixHandling(t *testing.T) {
	t.Setenv("NEARAI_EMBEDDING_MODEL", "Qwen/Qwen3-Embedding-0.6B")
	if got, want := nearDirectEmbeddingsModel(), "neardirect:Qwen/Qwen3-Embedding-0.6B"; got != want {
		t.Fatalf("nearDirectEmbeddingsModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_EMBEDDING_MODEL", "neardirect:Qwen/Qwen3-Embedding-0.6B")
	if got, want := nearDirectEmbeddingsModel(), "neardirect:Qwen/Qwen3-Embedding-0.6B"; got != want {
		t.Fatalf("nearDirectEmbeddingsModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the neardirect: prefix must still be prefixed.
	t.Setenv("NEARAI_EMBEDDING_MODEL", "hf:org/embedding-model")
	if got, want := nearDirectEmbeddingsModel(), "neardirect:hf:org/embedding-model"; got != want {
		t.Fatalf("nearDirectEmbeddingsModel() = %q, want %q", got, want)
	}
}

func TestIntegration_NearDirect_Embeddings(t *testing.T) {
	skipNearDirectIntegration(t)

	proxySrv := newProxyServer(t, integrationNearDirectConfig(t))
	defer proxySrv.Close()

	model := nearDirectEmbeddingsModel()
	body := `{"model":"` + model + `","input":"The quick brown fox jumps over the lazy dog"}`
	resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/embeddings", body)
	if err != nil {
		t.Fatalf("POST embeddings: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	assertEmbeddingsResponse(t, respBody)
}

func TestIntegration_NearDirect_Embeddings_E2EE(t *testing.T) {
	skipNearDirectIntegration(t)

	proxySrv := newProxyServer(t, integrationNearDirectE2EEConfig(t))
	defer proxySrv.Close()

	model := nearDirectEmbeddingsModel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "StringInput",
			body: `{"model":"` + model + `","input":"The quick brown fox jumps over the lazy dog"}`,
		},
		{
			name: "ArrayInput",
			body: `{"model":"` + model + `","input":["alpha text","beta text"]}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/embeddings", tc.body)
			if err != nil {
				t.Fatalf("POST embeddings (%s): %v", tc.name, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				respBody, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
			}

			respBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			assertEmbeddingsResponse(t, respBody)
		})
	}
}

func nearCloudEmbeddingsModel() string {
	if m := os.Getenv("NEARAI_EMBEDDING_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:Qwen/Qwen3-Embedding-0.6B"
}

func TestIntegration_NearCloud_Embeddings_E2EE(t *testing.T) {
	skipNearCloudIntegration(t)

	proxySrv := newProxyServer(t, integrationNearCloudE2EEConfig(t))
	defer proxySrv.Close()

	model := nearCloudEmbeddingsModel()
	tests := []struct {
		name string
		body string
	}{
		{
			name: "StringInput",
			body: `{"model":"` + model + `","input":"The quick brown fox jumps over the lazy dog"}`,
		},
		{
			name: "ArrayInput",
			body: `{"model":"` + model + `","input":["alpha text","beta text"]}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/embeddings", tc.body)
			if err != nil {
				t.Fatalf("POST embeddings (%s): %v", tc.name, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				respBody, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
			}

			respBody, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			assertEmbeddingsResponse(t, respBody)
		})
	}
}

// --------------------------------------------------------------------------
// Chutes embeddings integration
// --------------------------------------------------------------------------

func chutesEmbeddingsModel(t *testing.T) string {
	t.Helper()
	m := os.Getenv("CHUTES_EMBEDDING_MODEL")
	if m == "" {
		t.Skip("CHUTES_EMBEDDING_MODEL not set; Chutes does not currently list embedding models")
	}
	if strings.HasPrefix(m, "chutes:") {
		return m
	}
	return "chutes:" + m
}

func TestIntegration_Chutes_Embeddings(t *testing.T) {
	skipChutesIntegration(t)

	// Chutes embeddings with E2EE disabled to test basic flow.
	proxySrv := newProxyServer(t, integrationChutesPlaintextConfig(t))
	defer proxySrv.Close()

	model := chutesEmbeddingsModel(t)
	body := `{"model":"` + model + `","input":"The quick brown fox jumps over the lazy dog"}`
	resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/embeddings", body)
	if err != nil {
		t.Fatalf("POST embeddings: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	assertEmbeddingsResponse(t, respBody)
}

func TestIntegration_Chutes_EmbeddingsE2EE(t *testing.T) {
	skipChutesIntegration(t)

	proxySrv := newProxyServer(t, integrationChutesE2EEConfig(t))
	defer proxySrv.Close()

	model := chutesEmbeddingsModel(t)
	body := `{"model":"` + model + `","input":"The quick brown fox jumps over the lazy dog"}`
	resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/embeddings", body)
	if err != nil {
		t.Fatalf("POST embeddings: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
	}

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	assertEmbeddingsResponse(t, respBody)
}

// --------------------------------------------------------------------------
// PhalaCloud embeddings integration
// --------------------------------------------------------------------------

// phalaCloudEmbeddingsModel returns the model for phalacloud embedding tests.
func phalaCloudEmbeddingsModel() string {
	if m := os.Getenv("PHALA_EMBEDDING_MODEL"); m != "" {
		if strings.HasPrefix(m, "phalacloud:") {
			return m
		}
		return "phalacloud:" + m
	}
	return "phalacloud:qwen/qwen3-embedding-8b"
}

func TestIntegration_PhalaCloud_Embeddings(t *testing.T) {
	t.Setenv("PHALA_API_KEY", "unused")
	var connections atomic.Int32
	upstream := httptest.NewUnstartedServer(http.NotFoundHandler())
	upstream.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	upstream.StartTLS()
	defer upstream.Close()
	cfg := integrationPhalaCloudConfig(t)
	cfg.Providers["phalacloud"].BaseURL = upstream.URL
	srv := newProxyServer(t, cfg)
	dataBody, err := json.Marshal(map[string]string{"model": phalaCloudEmbeddingsModel(), "input": "test"})
	if err != nil {
		t.Fatal("encode embeddings request")
	}
	body := string(dataBody)
	resp, err := integrationPostJSON(t, srv.URL+"/v1/embeddings", body)
	if err != nil {
		t.Fatal("embeddings request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("embeddings returned %d", resp.StatusCode)
	}
	var reply struct {
		Error struct {
			Type     string `json:"type"`
			Provider string `json:"provider"`
			Endpoint string `json:"endpoint"`
		} `json:"error"`
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, e2ee.MaxNonStreamResponseBytes+1))
	if err != nil || len(data) > e2ee.MaxNonStreamResponseBytes {
		t.Fatal("invalid refusal body")
	}
	if _, _, err := jsonstrict.Unmarshal(data, &reply); err != nil || reply.Error.Type != "e2ee_not_covered" || reply.Error.Provider != "phalacloud" || reply.Error.Endpoint != "/v1/embeddings" {
		t.Fatal("unexpected embeddings refusal")
	}
	if connections.Load() != 0 {
		t.Fatal("uncovered request contacted the gateway")
	}
}

// --------------------------------------------------------------------------
// Helpers
// --------------------------------------------------------------------------

// assertEmbeddingsResponse validates the response body matches OpenAI embeddings spec.
func assertEmbeddingsResponse(t *testing.T, body []byte) {
	t.Helper()

	var resp struct {
		Object string `json:"object"`
		Data   []struct {
			Object    string    `json:"object"`
			Embedding []float64 `json:"embedding"`
			Index     int       `json:"index"`
		} `json:"data"`
		Model string `json:"model"`
		Usage struct {
			PromptTokens int `json:"prompt_tokens"`
			TotalTokens  int `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode embeddings response: %v (%s)", err, diagnosticBodySnippet(body))
	}

	if resp.Object != "list" {
		t.Errorf("object = %q, want %q", resp.Object, "list")
	}
	if len(resp.Data) == 0 {
		t.Fatal("no embedding data in response")
	}
	if resp.Data[0].Object != "embedding" {
		t.Errorf("data[0].object = %q, want %q", resp.Data[0].Object, "embedding")
	}
	if len(resp.Data[0].Embedding) == 0 {
		t.Error("embedding vector is empty")
	}
	t.Logf("embeddings: model=%s dimensions=%d tokens=%d",
		resp.Model, len(resp.Data[0].Embedding), resp.Usage.TotalTokens)
}
