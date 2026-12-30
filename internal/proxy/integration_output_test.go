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

func TestIntegrationOutputPrivacy(t *testing.T) {
	const marker = "synthetic-confidential-value"
	const child = "TEEP_OUTPUT_CASE"
	if mode := os.Getenv(child); mode != "" {
		resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(nonStreamResponse(marker)))}
		switch mode {
		case "message":
			assertNonStreamResponse(t, resp)
		case "stream":
			resp.Body = io.NopCloser(strings.NewReader(streamSSE(marker)))
			assertStreamResponse(t, resp)
		case "status":
			resp.StatusCode = http.StatusBadGateway
			assertNonStreamResponse(t, resp)
		case "tool":
			assertToolCallLeavesPlaintext(t, "test", []integrationToolCallLeaf{{ID: "id", Type: "function", Name: marker, Arguments: "{}"}})
		case "null location", "numeric location", "blank location", "duplicate location", "repeated id":
			args := map[string]string{"null location": `{"location":null}`, "numeric location": `{"location":2}`, "blank location": `{"location":" "}`, "duplicate location": `{"location":"a","location":"b"}`, "repeated id": `{"location":"a"}`}
			call := integrationToolCallLeaf{ID: "one", Type: "function", Name: "get_weather", Arguments: args[mode]}
			calls := []integrationToolCallLeaf{call}
			if mode == "repeated id" {
				calls = append(calls, call)
			}
			assertToolCallLeavesPlaintext(t, "test", calls)
		case "arguments":
			assertToolCallLeavesPlaintext(t, "test", []integrationToolCallLeaf{{ID: "id", Type: "function", Name: "get_weather", Arguments: marker}})
		case "index":
			calls, err := decodeStreamToolCallLeaves([]string{`{"choices":[{"delta":{"tool_calls":[{"index":87531269,"function":{"name":"synthetic-confidential-value"}}]}}]}`})
			if err != nil || len(calls) != 1 {
				t.Fatal("stream setup failed")
			}
			assertToolCallLeavesPlaintext(t, "test", calls)
		case "malformed":
			resp.Body = io.NopCloser(strings.NewReader(`{"api_key":"synthetic-credential"`))
			assertNonStreamResponse(t, resp)
		case "no tool":
			if !assertNonStreamToolCallLeaves(t, resp, "test", namedTool) {
				t.Skip("tool coverage unavailable")
			}
		default:
			t.Fatal("invalid mode")
		}
		return
	}
	for _, mode := range []string{"message", "stream", "status", "tool", "arguments", "index", "malformed", "no tool", "null location", "numeric location", "blank location", "duplicate location", "repeated id"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestIntegrationOutputPrivacy$", "-test.v")
		cmd.Env = append(os.Environ(), child+"="+mode)
		output, err := cmd.CombinedOutput()
		wantFailure := mode != "message" && mode != "stream" && mode != "no tool"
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
