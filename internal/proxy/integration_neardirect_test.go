package proxy_test

import (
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

// skipNearDirectIntegration skips the test if NEARAI_API_KEY is unset or if
// running under go test -short.
func skipNearDirectIntegration(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	if os.Getenv("NEARAI_API_KEY") == "" {
		t.Skip("NEARAI_API_KEY not set")
	}
}

// nearDirectIntegrationModel returns the NEAR AI model to use, defaulting to a
// known-good model if NEARAI_E2EE_MODEL is unset.
func nearDirectIntegrationModel() string {
	if m := os.Getenv("NEARAI_E2EE_MODEL"); m != "" {
		if strings.HasPrefix(m, "neardirect:") {
			return m
		}
		return "neardirect:" + m
	}
	return "neardirect:z-ai/glm-5.3-flash"
}

func TestNearDirectIntegrationModel_PrefixHandling(t *testing.T) {
	t.Setenv("NEARAI_E2EE_MODEL", "")
	if got, want := nearDirectIntegrationModel(), "neardirect:z-ai/glm-5.3-flash"; got != want {
		t.Fatalf("nearDirectIntegrationModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_E2EE_MODEL", "Qwen/Qwen3.5-122B-A10B")
	if got, want := nearDirectIntegrationModel(), "neardirect:Qwen/Qwen3.5-122B-A10B"; got != want {
		t.Fatalf("nearDirectIntegrationModel() = %q, want %q", got, want)
	}

	t.Setenv("NEARAI_E2EE_MODEL", "neardirect:Qwen/Qwen3.5-122B-A10B")
	if got, want := nearDirectIntegrationModel(), "neardirect:Qwen/Qwen3.5-122B-A10B"; got != want {
		t.Fatalf("nearDirectIntegrationModel() = %q, want %q", got, want)
	}

	// Model ID containing ':' but without the neardirect: prefix must still be prefixed.
	t.Setenv("NEARAI_E2EE_MODEL", "other-provider/model:v2")
	if got, want := nearDirectIntegrationModel(), "neardirect:other-provider/model:v2"; got != want {
		t.Fatalf("nearDirectIntegrationModel() = %q, want %q", got, want)
	}
}

// TLS-only tests use online serve policy with the explicit E2EE allowance.
func integrationNearDirectConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr:        "127.0.0.1:0",
		Offline:           false,
		ProviderAllowFail: map[string][]string{"neardirect": append(config.MergedAllowFail("neardirect", "", &config.Config{}, false), attestation.FactorE2EEUsable)},
		Providers: map[string]*config.Provider{
			"neardirect": {
				Name:    "neardirect",
				BaseURL: "https://completions.near.ai",
				APIKey:  os.Getenv("NEARAI_API_KEY"),
				E2EE:    false,
			},
		},
	}
}

// integrationNearDirectE2EEConfig returns a config pointing at the live
// completions.near.ai endpoints with E2EE and the online serve policy enabled.
func integrationNearDirectE2EEConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		ListenAddr: "127.0.0.1:0",
		Offline:    false,
		Providers: map[string]*config.Provider{
			"neardirect": {
				Name:    "neardirect",
				BaseURL: "https://completions.near.ai",
				APIKey:  os.Getenv("NEARAI_API_KEY"),
				E2EE:    true,
			},
		},
	}
}

func postNearDirectContentChat(t *testing.T, proxyURL, model string, stream bool) *http.Response {
	t.Helper()
	// GLM-5.3-Flash chat_template.jinja accepts reasoning_effort in ['low', 'high']
	// and falls back to 'max' for any other value (including 'none').
	body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":64,"reasoning_effort":"low"}`,
		model, integrationPrompt, stream)
	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST NEAR Direct content chat: %v", err)
	}
	return resp
}

func TestIntegration_NearDirect(t *testing.T) {
	skipNearDirectIntegration(t)

	plain := newProxyServer(t, integrationNearDirectConfig(t))
	encrypted := newProxyServer(t, integrationNearDirectE2EEConfig(t))

	t.Run("NonStream", func(t *testing.T) { runNearDirectNonStream(t, plain.URL) })
	t.Run("Streaming", func(t *testing.T) { runNearDirectStreaming(t, plain.URL) })
	t.Run("Models", func(t *testing.T) { runNearDirectModels(t, plain.URL) })
	t.Run("E2EEStreaming", func(t *testing.T) { runNearDirectE2EEStreaming(t, encrypted.URL) })
	t.Run("E2EENonStream", func(t *testing.T) { runNearDirectE2EENonStream(t, encrypted.URL) })
	t.Run("AttestationReport", func(t *testing.T) { runNearDirectAttestationReport(t, encrypted.URL) })
	t.Run("E2EEStreamingWithTools", func(t *testing.T) { runNearDirectE2EEStreamingWithTools(t, encrypted.URL) })
	t.Run("E2EENonStreamWithTools", func(t *testing.T) { runNearDirectE2EENonStreamWithTools(t, encrypted.URL) })
	t.Run("GLMReasoning", func(t *testing.T) { runNearDirectGLMReasoning(t, plain.URL, encrypted.URL) })
	t.Run("E2EEStreamingMultimodalContentArray", func(t *testing.T) { runNearDirectE2EEStreamingMultimodalContentArray(t, encrypted.URL) })
	t.Run("E2EENonStreamMultimodalContentArray", func(t *testing.T) { runNearDirectE2EENonStreamMultimodalContentArray(t, encrypted.URL) })
	t.Run("ToolResultJSONArray", func(t *testing.T) {
		runToolResultJSONArrayTests(t, plain.URL, encrypted.URL, nearDirectIntegrationModel())
	})
}

func runNearDirectGLMReasoning(t *testing.T, plainURL, e2eeURL string) {
	t.Helper()
	const model = "neardirect:z-ai/glm-5.3-flash"
	runReasoningResponseTests(t, plainURL, e2eeURL, model)
	t.Run("Repairs", func(t *testing.T) {
		runGLMReasoningRepairTests(t, e2eeURL, model)
	})
}

func runNearDirectNonStream(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearDirectContentChat(t, proxyURL, nearDirectIntegrationModel(), false)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	content := extractMessageContent(t, body)
	if !isPrintableUTF8(content) {
		t.Errorf("content is not valid printable UTF-8: %q", content)
	}
	t.Logf("response: %q", content)
}

func runNearDirectStreaming(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearDirectContentChat(t, proxyURL, nearDirectIntegrationModel(), true)
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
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
		t.Errorf("aggregated content is not valid printable UTF-8: %q", content)
	}
	t.Logf("response (%d chunks): %q", len(chunks), content)
}

func runNearDirectModels(t *testing.T, proxyURL string) {
	t.Helper()
	resp, err := integrationClient.Get(proxyURL + "/v1/models")
	if err != nil {
		t.Fatalf("GET /v1/models: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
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
		if !strings.HasPrefix(m.ID, "neardirect:") {
			t.Errorf("model id = %q, want neardirect: prefix", m.ID)
		}
		if m.OwnedBy != "nearai" {
			t.Errorf("model %q owned_by = %q, want %q", m.ID, m.OwnedBy, "nearai")
		}
	}
}

func runNearDirectE2EEStreaming(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearDirectContentChat(t, proxyURL, nearDirectIntegrationModel(), true)
	defer resp.Body.Close()
	assertStreamResponse(t, resp)
}

func runNearDirectE2EENonStream(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postNearDirectContentChat(t, proxyURL, nearDirectIntegrationModel(), false)
	defer resp.Body.Close()
	assertNonStreamResponse(t, resp)
}

func runNearDirectAttestationReport(t *testing.T, proxyURL string) {
	t.Helper()
	// Use the suite's online E2EE proxy and its current authorization.
	model := nearDirectIntegrationModel()
	_, upstreamModel, _ := strings.Cut(model, ":")

	// A successful encrypted request publishes and promotes one route authorization.
	chatResp := postNearDirectContentChat(t, proxyURL, model, false)
	defer chatResp.Body.Close()
	assertNonStreamResponse(t, chatResp)

	reportURL := fmt.Sprintf("%s/v1/tee/report?provider=neardirect&model=%s", proxyURL, upstreamModel)
	reportResp, err := integrationClient.Get(reportURL)
	if err != nil {
		t.Fatalf("GET report: %v", err)
	}
	defer reportResp.Body.Close()

	if reportResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(reportResp.Body)
		t.Fatalf("status = %d, want 200; body=%s", reportResp.StatusCode, body)
	}

	var report attestation.VerificationReport
	if err := json.NewDecoder(reportResp.Body).Decode(&report); err != nil {
		t.Fatalf("decode report: %v", err)
	}

	// Verify Tier 1 factors all pass.
	tier1 := []string{
		"nonce_match",
		"tee_quote_present",
		"tee_quote_structure",
		"tee_cert_chain",
		"tee_quote_signature",
		"tee_debug_disabled",
		"signing_key_present",
	}
	for _, name := range tier1 {
		f, ok := findFactor(report.Factors, name)
		if !ok {
			t.Errorf("factor %q not found in report", name)
			continue
		}
		if f.Status != attestation.Pass {
			t.Errorf("factor %q: status = %v, want Pass; detail: %s", name, f.Status, f.Detail)
		}
	}

	// Verify REPORTDATA binding passes.
	f, ok := findFactor(report.Factors, "tee_reportdata_binding")
	if !ok {
		t.Error("factor tee_reportdata_binding not found")
	} else if f.Status != attestation.Pass {
		t.Errorf("tee_reportdata_binding: status = %v, want Pass; detail: %s", f.Status, f.Detail)
	}

	// Verify TLS key binding passes (NEAR AI-specific; Venice fails this).
	f, ok = findFactor(report.Factors, "tls_key_binding")
	if !ok {
		t.Error("factor tls_key_binding not found")
	} else if f.Status != attestation.Pass {
		t.Errorf("tls_key_binding: status = %v, want Pass; detail: %s", f.Status, f.Detail)
	}

	// Log every non-Pass factor so failures are visible in test output.
	for _, f := range report.Factors {
		if f.Status == attestation.Pass {
			continue
		}
		logReportFactor(t, f)
	}

	logReportScore(t, &report)
}

func runNearDirectE2EEStreamingWithTools(t *testing.T, proxyURL string) {
	t.Helper()
	// Validate that tool-call function leaves are surfaced as plaintext after E2EE relay decryption.
	resp := postChatWithTools(t, proxyURL, nearDirectIntegrationModel(), true)
	defer resp.Body.Close()
	if !assertStreamToolCallLeaves(t, resp, "neardirect") {
		t.Fatal("neardirect: expected at least one tool call in streaming tools integration test")
	}
}

func runNearDirectE2EENonStreamWithTools(t *testing.T, proxyURL string) {
	t.Helper()
	resp := postChatWithTools(t, proxyURL, nearDirectIntegrationModel(), false)
	defer resp.Body.Close()
	if !assertNonStreamToolCallLeaves(t, resp, "neardirect") {
		t.Fatal("neardirect: expected at least one tool call in non-stream tools integration test")
	}
}

func runNearDirectE2EEStreamingMultimodalContentArray(t *testing.T, proxyURL string) {
	t.Helper()
	model := nearDirectVLModel()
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

	assertStreamMultimodalResponse(t, resp, "neardirect")
}

func runNearDirectE2EENonStreamMultimodalContentArray(t *testing.T, proxyURL string) {
	t.Helper()
	model := nearDirectVLModel()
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

	assertNonStreamMultimodalResponse(t, resp, "neardirect")
}
