package proxy_test

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func runIntegrationOutputPrivacyCase(t *testing.T, mode, marker string) {
	t.Helper()
	resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(nonStreamResponse(marker)))}
	cases := map[string]func(){
		"message": func() { assertNonStreamResponse(t, resp) },
		"stream": func() {
			resp.Body = io.NopCloser(strings.NewReader(streamSSE(marker)))
			assertStreamResponse(t, resp)
		},
		"status": func() {
			resp.StatusCode = http.StatusBadGateway
			assertNonStreamResponse(t, resp)
		},
		"tool": func() {
			assertToolCallLeavesPlaintext(t, "test", []integrationToolCallLeaf{{ID: "id", Type: "function", Name: marker, Arguments: "{}"}})
		},
		"arguments": func() {
			assertToolCallLeavesPlaintext(t, "test", []integrationToolCallLeaf{{ID: "id", Type: "function", Name: "get_weather", Arguments: marker}})
		},
		"index": func() {
			calls, err := decodeStreamToolCallLeaves([]string{`{"choices":[{"delta":{"tool_calls":[{"index":87531269,"function":{"name":"synthetic-confidential-value"}}]}}]}`})
			if err != nil || len(calls) != 1 {
				t.Fatal("stream setup failed")
			}
			assertToolCallLeavesPlaintext(t, "test", calls)
		},
		"malformed": func() {
			resp.Body = io.NopCloser(strings.NewReader(`{"api_key":"synthetic-credential"`))
			assertNonStreamResponse(t, resp)
		},
		"no tool": func() {
			if !assertNonStreamToolCallLeaves(t, resp, "test", namedTool) {
				t.Skip("tool coverage unavailable")
			}
		},
		"images malformed":     func() { assertImagesResponse(t, []byte(`{"error":"`+marker+`"`)) },
		"audio text":           func() { assertAudioResponse(t, []byte(`{"text":"`+marker+`"}`)) },
		"audio malformed":      func() { assertAudioResponse(t, []byte(`{"error":"`+marker+`"`)) },
		"rerank malformed":     func() { assertRerankResponse(t, []byte(`{"error":"`+marker+`"`)) },
		"score malformed":      func() { assertScoreResponse(t, []byte(`{"error":"`+marker+`"`)) },
		"embeddings malformed": func() { assertEmbeddingsResponse(t, []byte(`{"error":"`+marker+`"`)) },
		"chat shape error": func() {
			resp.StatusCode = http.StatusBadGateway
			assertChatShapeResponse(t, resp, false)
		},
		"chat shape stream malformed": func() {
			resp.Body = io.NopCloser(strings.NewReader("data: {\"broken\":\"" + marker + "\"\n\ndata: [DONE]\n\n"))
			assertChatShapeResponse(t, resp, true)
		},
		"responses malformed": func() {
			resp.Body = io.NopCloser(strings.NewReader(`{"broken":"` + marker + `"`))
			assertResponsesResponse(t, resp, false)
		},
		"responses stream malformed": func() {
			resp.Body = io.NopCloser(strings.NewReader("data: {\"broken\":\"" + marker + "\"\n\ndata: [DONE]\n\n"))
			assertResponsesResponse(t, resp, true)
		},
		"tinfoil embeddings malformed": func() {
			resp.Body = io.NopCloser(strings.NewReader(`{"broken":"` + marker + `"`))
			assertTinfoilEmbeddingsResponse(t, resp)
		},
	}
	if fn, ok := cases[mode]; ok {
		fn()
		return
	}
	args := map[string]string{
		"null location":      `{"location":null}`,
		"numeric location":   `{"location":2}`,
		"blank location":     `{"location":" "}`,
		"duplicate location": `{"location":"a","location":"b"}`,
		"repeated id":        `{"location":"a"}`,
	}
	arg, ok := args[mode]
	if !ok {
		t.Fatal("invalid mode")
	}
	call := integrationToolCallLeaf{ID: "one", Type: "function", Name: "get_weather", Arguments: arg}
	calls := []integrationToolCallLeaf{call}
	if mode == "repeated id" {
		calls = append(calls, call)
	}
	assertToolCallLeavesPlaintext(t, "test", calls)
}

func TestIntegrationOutputPrivacy(t *testing.T) {
	const marker = "synthetic-confidential-value"
	const child = "TEEP_OUTPUT_CASE"
	if mode := os.Getenv(child); mode != "" {
		runIntegrationOutputPrivacyCase(t, mode, marker)
		return
	}
	for _, mode := range []string{
		"message", "stream", "status", "tool", "arguments", "index", "malformed", "no tool",
		"null location", "numeric location", "blank location", "duplicate location", "repeated id",
		"images malformed", "audio text", "audio malformed", "rerank malformed", "score malformed",
		"embeddings malformed", "chat shape error", "chat shape stream malformed",
		"responses malformed", "responses stream malformed", "tinfoil embeddings malformed",
	} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIntegrationOutputPrivacy$", "-test.v")
		cmd.Env = append(os.Environ(), child+"="+mode)
		output, err := cmd.CombinedOutput()
		wantFailure := mode != "message" && mode != "stream" && mode != "no tool" && mode != "audio text"
		if (err != nil) != wantFailure || !bytes.Contains(output, []byte("=== RUN   TestIntegrationOutputPrivacy")) {
			t.Errorf("unexpected child status for %s", mode)
		}
		if wantFailure && !bytes.Contains(output, []byte("--- FAIL: TestIntegrationOutputPrivacy")) || mode == "no tool" && !bytes.Contains(output, []byte("--- SKIP: TestIntegrationOutputPrivacy")) || bytes.Contains(output, []byte("stream setup failed")) {
			t.Errorf("missing expected result for %s", mode)
		}
		if bytes.Contains(output, []byte(marker)) || bytes.Contains(output, []byte("87531269")) || bytes.Contains(output, []byte("synthetic-credential")) {
			t.Errorf("disclosed inference content for %s", mode)
		}
	}
}
