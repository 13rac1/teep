package proxy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
)

// skipNearCloudIntegration skips the test if NEARAI_API_KEY is unset or if
// running under go test -short.
func skipNearCloudIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("NEARAI_API_KEY") == "" {
		t.Skip("NEARAI_API_KEY not set")
	}
}

// nearCloudIntegrationModel returns the model to use for nearcloud tests.
func nearCloudIntegrationModel() string {
	if m := os.Getenv("NEARAI_E2EE_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:z-ai/glm-5.3-flash"
}

func TestNearCloudIntegrationModel_PrefixHandling(t *testing.T) {
	t.Setenv("NEARAI_E2EE_MODEL", "")
	if got, want := nearCloudIntegrationModel(), "nearcloud:z-ai/glm-5.3-flash"; got != want {
		t.Fatalf("nearCloudIntegrationModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_E2EE_MODEL", "Qwen/Qwen3.5-122B-A10B")
	if got, want := nearCloudIntegrationModel(), "nearcloud:Qwen/Qwen3.5-122B-A10B"; got != want {
		t.Fatalf("nearCloudIntegrationModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_E2EE_MODEL", "nearcloud:Qwen/Qwen3.5-122B-A10B")
	if got, want := nearCloudIntegrationModel(), "nearcloud:Qwen/Qwen3.5-122B-A10B"; got != want {
		t.Fatalf("nearCloudIntegrationModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the nearcloud: prefix must still be prefixed.
	t.Setenv("NEARAI_E2EE_MODEL", "other-provider/model:v2")
	if got, want := nearCloudIntegrationModel(), "nearcloud:other-provider/model:v2"; got != want {
		t.Fatalf("nearCloudIntegrationModel() = %q, want %q", got, want)
	}
}

// TLS-only gateway tests use online serve policy with the explicit E2EE allowance.
func integrationNearCloudConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr:        "127.0.0.1:0",
		Offline:           false,
		ProviderAllowFail: map[string][]string{"nearcloud": append(config.MergedAllowFail("nearcloud", "", &config.Config{}, false), attestation.FactorE2EEUsable)},
		Providers: map[string]*config.Provider{
			"nearcloud": {
				Name:    "nearcloud",
				BaseURL: "https://cloud-api.near.ai",
				APIKey:  os.Getenv("NEARAI_API_KEY"),
				E2EE:    false,
			},
		},
	}
}

// integrationNearCloudE2EEConfig returns a config pointing at the live
// cloud-api.near.ai gateway with E2EE and the online serve policy enabled.
func integrationNearCloudE2EEConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    false,
		Providers: map[string]*config.Provider{
			"nearcloud": {
				Name:    "nearcloud",
				BaseURL: "https://cloud-api.near.ai",
				APIKey:  os.Getenv("NEARAI_API_KEY"),
				E2EE:    true,
			},
		},
	}
}

func postNearCloudContentChat(t *testing.T, proxyURL, model string, stream bool) *http.Response {
	t.Helper()
	// GLM-5.3-Flash chat_template.jinja accepts reasoning_effort in ['low', 'high']
	// and falls back to 'max' for any other value (including 'none').
	body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":64,"reasoning_effort":"low"}`,
		model, integrationPrompt, stream)
	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST NearCloud content chat: %v", err)
	}
	return resp
}

func TestIntegration_NearCloud(t *testing.T) {
	skipNearCloudIntegration(t)

	plain := newProxyServer(t, integrationNearCloudConfig(t))
	encrypted := newProxyServer(t, integrationNearCloudE2EEConfig(t))

	t.Run("NonStream", func(t *testing.T) { runNearCloudNonStream(t, plain.URL) })
	t.Run("Streaming", func(t *testing.T) { runNearCloudStreaming(t, plain.URL) })
	t.Run("Models", func(t *testing.T) { runNearCloudModels(t, plain.URL) })
	t.Run("E2EEStreaming", func(t *testing.T) { runNearCloudE2EEStreaming(t, encrypted.URL) })
	t.Run("E2EENonStream", func(t *testing.T) { runNearCloudE2EENonStream(t, encrypted.URL) })
	t.Run("AttestationReport", func(t *testing.T) { runNearCloudAttestationReport(t, encrypted.URL) })
	t.Run("E2EEStreamingWithTools", func(t *testing.T) { runNearCloudE2EEStreamingWithTools(t, encrypted.URL) })
	t.Run("E2EENonStreamWithTools", func(t *testing.T) { runNearCloudE2EENonStreamWithTools(t, encrypted.URL) })
	t.Run("GLMReasoning", func(t *testing.T) { runNearCloudGLMReasoning(t, plain.URL, encrypted.URL) })
	t.Run("E2EEStreamingMultimodalContentArray", func(t *testing.T) { runNearCloudE2EEStreamingMultimodalContentArray(t, encrypted.URL) })
	t.Run("E2EENonStreamMultimodalContentArray", func(t *testing.T) { runNearCloudE2EENonStreamMultimodalContentArray(t, encrypted.URL) })
}

func runNearCloudGLMReasoning(t *testing.T, plainURL, e2eeURL string) {
	t.Helper()
	const model = "nearcloud:z-ai/glm-5.3-flash"
	runReasoningResponseTests(t, plainURL, e2eeURL, model)
	t.Run("Repairs", func(t *testing.T) {
		runGLMReasoningRepairTests(t, e2eeURL, model)
	})
}

func runNearCloudNonStream(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearCloudContentChat(t, proxyURL, nearCloudIntegrationModel(), false)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(body))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	content := extractMessageContent(t, body)
	if !isPrintableUTF8(content) {
		t.Errorf("content is not valid printable UTF-8 (%d bytes)", len(content))
	}
	t.Logf("response: %d bytes", len(content))
}

func runNearCloudStreaming(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearCloudContentChat(t, proxyURL, nearCloudIntegrationModel(), true)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(body))
	}

	chunks := readSSEChunks(t, resp.Body)
	if len(chunks) == 0 {
		t.Fatal("no SSE chunks received")
	}

	var sb strings.Builder
	for _, c := range chunks {
		sb.WriteString(extractDeltaContent(t, c))
	}
	content := sb.String()
	if !isPrintableUTF8(content) {
		t.Errorf("aggregated content is not valid printable UTF-8 (%d bytes)", len(content))
	}
	t.Logf("response (%d chunks, %d bytes)", len(chunks), len(content))
}

func runNearCloudModels(t *testing.T, proxyURL string) {
	t.Helper()
	resp, err := integrationClient.Get(proxyURL + "/v1/models")
	if err != nil {
		t.Fatalf("GET /v1/models: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(body))
	}

	var result struct {
		Object string `json:"object"`
		Data   []struct {
			ID      string `json:"id"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode /v1/models: %v", err)
	}

	if result.Object != "list" {
		t.Fatalf("object = %q, want %q", result.Object, "list")
	}
	if len(result.Data) == 0 {
		t.Fatal("/v1/models returned no models")
	}

	for _, m := range result.Data {
		if !strings.HasPrefix(m.ID, "nearcloud:") {
			t.Errorf("model id = %q, want nearcloud: prefix", m.ID)
		}
		if m.OwnedBy != "nearai" {
			t.Errorf("model %q owned_by = %q, want %q", m.ID, m.OwnedBy, "nearai")
		}
	}
}

func runNearCloudE2EEStreaming(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearCloudContentChat(t, proxyURL, nearCloudIntegrationModel(), true)
	defer resp.Body.Close()
	assertStreamResponse(t, resp)
}

func runNearCloudE2EENonStream(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearCloudContentChat(t, proxyURL, nearCloudIntegrationModel(), false)
	defer resp.Body.Close()
	assertNonStreamResponse(t, resp)
}

func runNearCloudAttestationReport(t *testing.T, proxyURL string) {
	t.Helper()
	// Use the suite's online E2EE proxy and its current authorization.
	model := nearCloudIntegrationModel()
	_, upstreamModel, _ := strings.Cut(model, ":")

	// Exercise E2EE even when this subtest is selected on its own.
	chatResp := postNearCloudContentChat(t, proxyURL, model, false)
	defer chatResp.Body.Close()
	assertNonStreamResponse(t, chatResp)

	reportURL := fmt.Sprintf("%s/v1/tee/report?provider=nearcloud&model=%s", proxyURL, upstreamModel)
	reportResp, err := integrationClient.Get(reportURL)
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer reportResp.Body.Close()

	if reportResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(reportResp.Body)
		t.Fatalf("status = %d, want 200 (%s)", reportResp.StatusCode, diagnosticBodySnippet(body))
	}

	var report attestation.VerificationReport
	if err := json.NewDecoder(reportResp.Body).Decode(&report); err != nil {
		t.Fatalf("decode report: %v", err)
	}

	// Verify critical model factors (Tier 1 core + Tier 2 binding) all pass.
	mustPass := []string{
		// Tier 1: Core TDX.
		"nonce_match",
		"tee_quote_present",
		"tee_quote_structure",
		"tee_cert_chain",
		"tee_quote_signature",
		"tee_debug_disabled",
		"signing_key_present",
		// Tier 2: Binding & Crypto.
		"e2ee_capable",
		// e2ee_usable must be Pass after a live E2EE inference test.
		// This test issues a real encrypted request before fetching the
		// report, so the proxy should record that usability into the
		// cached report.
		"e2ee_usable",
	}
	for _, name := range mustPass {
		f, ok := findFactor(report.Factors, name)
		if !ok {
			t.Errorf("factor %q not found in report", name)
			continue
		}
		if f.Status != attestation.Pass {
			t.Errorf("factor %q: status = %v, want Pass; detail: %s", name, f.Status, f.Detail)
		}
	}

	// Verify gateway Tier 4 factors exist and critical ones pass.
	gatewayFactors := []string{
		"gateway_nonce_match",
		"gateway_tee_quote_present",
		"gateway_tee_quote_structure",
		"gateway_tee_cert_chain",
		"gateway_tee_quote_signature",
		"gateway_tee_debug_disabled",
		"gateway_compose_binding",
	}
	for _, name := range gatewayFactors {
		f, ok := findFactor(report.Factors, name)
		if !ok {
			t.Errorf("gateway factor %q not found in report", name)
			continue
		}
		logReportFactor(t, f)
	}

	// Gateway TDX core factors should pass.
	for _, name := range []string{
		"gateway_tee_quote_present",
		"gateway_tee_quote_structure",
		"gateway_tee_cert_chain",
		"gateway_tee_quote_signature",
		"gateway_tee_debug_disabled",
	} {
		f, ok := findFactor(report.Factors, name)
		if !ok {
			continue // already reported above
		}
		if f.Status != attestation.Pass {
			t.Errorf("gateway factor %q: status = %v, want Pass; detail: %s", name, f.Status, f.Detail)
		}
	}

	// Log every non-Pass factor.
	for _, f := range report.Factors {
		if f.Status == attestation.Pass {
			continue
		}
		logReportFactor(t, f)
	}

	logReportScore(t, &report)
}

func runNearCloudE2EEStreamingWithTools(t *testing.T, proxyURL string) {
	t.Helper()
	// Validate that tool-call function leaves are surfaced as plaintext after E2EE relay decryption.
	resp := postChatWithTools(t, proxyURL, nearCloudIntegrationModel(), true)
	defer resp.Body.Close()
	if !assertStreamToolCallLeaves(t, resp, "nearcloud", namedTool) {
		t.Fatal("nearcloud: expected at least one tool call in streaming tools integration test")
	}
}

func runNearCloudE2EENonStreamWithTools(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postChatWithTools(t, proxyURL, nearCloudIntegrationModel(), false)
	defer resp.Body.Close()
	if !assertNonStreamToolCallLeaves(t, resp, "nearcloud", namedTool) {
		t.Fatal("nearcloud: expected at least one tool call in non-stream tools integration test")
	}
}

func runNearCloudE2EEStreamingMultimodalContentArray(t *testing.T, proxyURL string) {
	t.Helper()
	model := nearCloudVLModel()
	body := fmt.Sprintf(`{
		"model": %q,
		"messages": [{
			"role": "user",
			"content": [
				{"type": "text", "text": "What color is this image? Answer in one word."},
				{"type": "image_url", "image_url": {"url": "data:image/png;base64,%s"}}
			]
		}],
		"stream": true,
		"max_tokens": 50,
		"reasoning_effort": "low"
	}`, model, testPNG())

	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST chat (multimodal stream E2EE): %v", err)
	}
	defer resp.Body.Close()

	assertStreamMultimodalResponse(t, resp, "nearcloud")
}

func runNearCloudE2EENonStreamMultimodalContentArray(t *testing.T, proxyURL string) {
	t.Helper()
	model := nearCloudVLModel()
	body := fmt.Sprintf(`{
		"model": %q,
		"messages": [{
			"role": "user",
			"content": [
				{"type": "text", "text": "What color is this image? Answer in one word."},
				{"type": "image_url", "image_url": {"url": "data:image/png;base64,%s"}}
			]
		}],
		"stream": false,
		"max_tokens": 50,
		"reasoning_effort": "low"
	}`, model, testPNG())

	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST chat (multimodal non-stream E2EE): %v", err)
	}
	defer resp.Body.Close()

	assertNonStreamMultimodalResponse(t, resp, "nearcloud")
}

// --------------------------------------------------------------------------
// NearCloud Images E2EE integration (FLUX via gateway)
// --------------------------------------------------------------------------

// nearCloudImagesModel returns the model for nearcloud image generation tests.
// Reuses the NEARAI_IMAGES_MODEL env var shared with neardirect tests.
func nearCloudImagesModel() string {
	if m := os.Getenv("NEARAI_IMAGES_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:black-forest-labs/FLUX.2-klein-4B"
}

func TestNearCloudImagesModel_PrefixHandling(t *testing.T) {
	t.Setenv("NEARAI_IMAGES_MODEL", "black-forest-labs/FLUX.2-klein-4B")
	if got, want := nearCloudImagesModel(), "nearcloud:black-forest-labs/FLUX.2-klein-4B"; got != want {
		t.Fatalf("nearCloudImagesModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_IMAGES_MODEL", "nearcloud:black-forest-labs/FLUX.2-klein-4B")
	if got, want := nearCloudImagesModel(), "nearcloud:black-forest-labs/FLUX.2-klein-4B"; got != want {
		t.Fatalf("nearCloudImagesModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the nearcloud: prefix must still be prefixed.
	t.Setenv("NEARAI_IMAGES_MODEL", "other-provider/model:v2")
	if got, want := nearCloudImagesModel(), "nearcloud:other-provider/model:v2"; got != want {
		t.Fatalf("nearCloudImagesModel() = %q, want %q", got, want)
	}
}

func TestIntegration_NearCloud_Images(t *testing.T) {
	skipNearCloudIntegration(t)

	t.Run("E2EE", func(t *testing.T) {
		proxySrv := newProxyServer(t, integrationNearCloudE2EEConfig(t))
		defer proxySrv.Close()

		model := nearCloudImagesModel()
		body := fmt.Sprintf(`{"model":%q,"prompt":"a solid red square","n":1,"size":"256x256","response_format":"b64_json"}`, model)

		resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/images/generations", body)
		if err != nil {
			t.Fatalf("POST images: %v", err)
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

		assertImagesResponse(t, respBody)
	})
}

// --------------------------------------------------------------------------
// NearCloud VL E2EE integration (serialize-and-encrypt via gateway)
// --------------------------------------------------------------------------

// nearCloudVLModel returns the model for nearcloud VL tests.
// Reuses the NEARAI_VL_MODEL env var shared with neardirect tests.
func nearCloudVLModel() string {
	if m := os.Getenv("NEARAI_VL_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:z-ai/glm-5.3-flash"
}

func TestNearCloudVLModel_PrefixHandling(t *testing.T) {
	t.Setenv("NEARAI_VL_MODEL", "")
	if got, want := nearCloudVLModel(), "nearcloud:z-ai/glm-5.3-flash"; got != want {
		t.Fatalf("nearCloudVLModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_VL_MODEL", "Qwen/Qwen3-VL-30B-A3B-Instruct")
	if got, want := nearCloudVLModel(), "nearcloud:Qwen/Qwen3-VL-30B-A3B-Instruct"; got != want {
		t.Fatalf("nearCloudVLModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_VL_MODEL", "nearcloud:Qwen/Qwen3-VL-30B-A3B-Instruct")
	if got, want := nearCloudVLModel(), "nearcloud:Qwen/Qwen3-VL-30B-A3B-Instruct"; got != want {
		t.Fatalf("nearCloudVLModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the nearcloud: prefix must still be prefixed.
	t.Setenv("NEARAI_VL_MODEL", "other-provider/model:v2")
	if got, want := nearCloudVLModel(), "nearcloud:other-provider/model:v2"; got != want {
		t.Fatalf("nearCloudVLModel() = %q, want %q", got, want)
	}
}

func TestIntegration_NearCloud_VL(t *testing.T) {
	skipNearCloudIntegration(t)

	t.Run("E2EE", func(t *testing.T) {
		proxySrv := newProxyServer(t, integrationNearCloudE2EEConfig(t))
		defer proxySrv.Close()

		model := nearCloudVLModel()
		body := fmt.Sprintf(`{
			"model": %q,
			"messages": [{
				"role": "user",
				"content": [
					{"type": "text", "text": "What color is this image? Answer in one word."},
					{"type": "image_url", "image_url": {"url": "data:image/png;base64,%s"}}
				]
			}],
			"stream": true,
			"max_tokens": 50,
			"reasoning_effort": "low"
		}`, model, testPNG())

		resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/chat/completions", body)
		if err != nil {
			t.Fatalf("POST chat (VL E2EE): %v", err)
		}
		defer resp.Body.Close()

		assertStreamResponse(t, resp)
	})
}

func nearCloudRerankModel() string {
	if m := os.Getenv("NEARAI_RERANK_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:Qwen/Qwen3-Reranker-0.6B"
}

func TestIntegration_NearCloud_Rerank_E2EE(t *testing.T) {
	skipNearCloudIntegration(t)

	proxySrv := newProxyServer(t, integrationNearCloudE2EEConfig(t))
	defer proxySrv.Close()

	model := nearCloudRerankModel()
	body := fmt.Sprintf(`{"model":%q,"query":"What is deep learning?","documents":["Deep learning is a subset of machine learning.","The weather today is sunny.","Neural networks have multiple layers."],"top_n":2}`, model)

	resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/rerank", body)
	if err != nil {
		t.Fatalf("POST rerank: %v", err)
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
	assertRerankResponse(t, respBody)
}

func nearCloudScoreModel() string {
	if m := os.Getenv("NEARAI_SCORE_MODEL"); m != "" {
		if strings.HasPrefix(m, "nearcloud:") {
			return m
		}
		return "nearcloud:" + m
	}
	return "nearcloud:Qwen/Qwen3-Reranker-0.6B"
}

func TestIntegration_NearCloud_Score_E2EE(t *testing.T) {
	skipNearCloudIntegration(t)

	proxySrv := newProxyServer(t, integrationNearCloudE2EEConfig(t))
	defer proxySrv.Close()

	model := nearCloudScoreModel()
	body := fmt.Sprintf(`{"model":%q,"text_1":"Deep learning is powerful.","text_2":"Neural networks learn layered representations."}`, model)

	resp, err := integrationPostJSON(t, proxySrv.URL+"/v1/score", body)
	if err != nil {
		t.Fatalf("POST score: %v", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", resp.StatusCode, diagnosticBodySnippet(respBody))
	}
	assertScoreResponse(t, respBody)
}

// TestIntegration_NearCloudV4 checks both client modes through the online
// gateway with the same policy as serve.
func TestIntegration_NearCloudV4(t *testing.T) {
	skipNearCloudIntegration(t)
	const upstream = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	const model = "nearcloud:" + upstream
	cfg := integrationNearCloudE2EEConfig(t)
	cfg.Providers["nearcloud"].NearV4Models = []string{upstream}

	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%t", stream), func(t *testing.T) {
			srv := newProxyServer(t, cfg)
			ctx, cancel := context.WithTimeout(t.Context(), integrationRequestTimeout(t))
			defer cancel()
			_, report, err := integrationChatAndReport(ctx, t, integrationClient, srv.URL, model, chatBodyForIntegration(model, stream), stream, noTools)
			if err != nil {
				t.Fatal(err)
			}
			if f, ok := findFactor(report.Factors, attestation.FactorE2EEUsable); !ok || f.Status != attestation.Pass || !strings.HasPrefix(f.Detail, "NEAR v4 ") {
				t.Fatal("missing verified v4 response")
			}
			if report.Blocked() || report.Model != upstream || report.Provider != "nearcloud" {
				t.Fatal("unexpected NEAR Cloud report")
			}
		})
	}
}
