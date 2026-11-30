package proxy_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func runReasoningResponseTests(t *testing.T, plainURL, e2eeURL, model string) {
	t.Helper()
	t.Run("NonStream", func(t *testing.T) {
		requireReasoningResponse(t, plainURL, model, false)
	})
	t.Run("E2EEStreaming", func(t *testing.T) {
		requireReasoningResponse(t, e2eeURL, model, true)
	})
}

func requireReasoningResponse(t *testing.T, proxyURL, model string, stream bool) {
	t.Helper()
	requireReasoningAttempts(t, stream, func() *http.Response {
		return postReasoningChat(t, proxyURL, model, stream)
	})
}

func requireReasoningAttempts(t *testing.T, stream bool, post func() *http.Response) {
	t.Helper()
	const maxAttempts = 3
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp := post()
		var reasoning, content string
		func() {
			defer resp.Body.Close()
			reasoning, content = readReasoningResponse(t, resp, stream)
		}()
		if !isUsableReasoningText(content) {
			t.Fatalf("content is empty or not valid printable UTF-8: length=%d", len(content))
		}
		if isUsableReasoningText(reasoning) {
			t.Logf("reasoning chat response: reasoning_bytes=%d content_bytes=%d attempts=%d", len(reasoning), len(content), attempt)
			return
		}
		t.Logf("reasoning attempt %d returned content without reasoning", attempt)
	}
	t.Fatalf("reasoning was empty or not valid printable UTF-8 in %d attempts", maxAttempts)
}

func postReasoningChat(t *testing.T, proxyURL, model string, stream bool) *http.Response {
	t.Helper()
	const prompt = "Calculate 17 times 23 and explain the calculation briefly."
	var body string
	if strings.Contains(strings.ToLower(model), "glm-5.3") {
		// GLM-5.3-Flash chat_template.jinja defaults to Reasoning Effort: Max
		// when reasoning_effort is omitted and ignores thinking/enable_thinking.
		// Setting reasoning_effort="high" lets it skip thinking on simple arithmetic.
		body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":512,"temperature":0}`,
			model, prompt, stream)
	} else {
		body = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}],"stream":%v,"max_tokens":512,"temperature":0,"reasoning_effort":"high","chat_template_kwargs":{"thinking":true,"enable_thinking":true}}`,
			model, prompt, stream)
	}
	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST reasoning chat: %v", err)
	}
	return resp
}

func runGLMReasoningRepairTests(t *testing.T, proxyURL, model string) {
	t.Helper()
	t.Run("PriorTurn", func(t *testing.T) {
		body := fmt.Sprintf(`{
			"model": %q,
			"messages": [
				{"role":"user","content":"What is one plus one?"},
				{"role":"assistant","reasoning_content":"I should add one and one.","content":"Two."},
				{"role":"user","content":"Multiply that previous answer by 19 and explain briefly."}
			],
			"max_tokens": 512
		}`, model)
		requireReasoningAttempts(t, false, func() *http.Response {
			return postRawReasoningChat(t, proxyURL, body)
		})
	})
	t.Run("TrailingUserAfterTool", func(t *testing.T) {
		body := fmt.Sprintf(`{
			"model": %q,
			"messages": [
				{"role":"user","content":"What is the weather in San Francisco?"},
				{"role":"assistant","reasoning_content":"I should call the weather tool.","content":null,"tool_calls":[{"id":"call_weather","type":"function","function":{"name":"get_weather","arguments":"{\"location\":\"San Francisco\"}"}}]},
				{"role":"tool","tool_call_id":"call_weather","content":"sunny"},
				{"role":"user","content":"Using that weather result, recommend two items to pack and explain briefly."}
			],
			"max_tokens": 512
		}`, model)
		requireReasoningAttempts(t, false, func() *http.Response {
			return postRawReasoningChat(t, proxyURL, body)
		})
	})
}

func postRawReasoningChat(t *testing.T, proxyURL, body string) *http.Response {
	t.Helper()
	resp, err := integrationPostJSON(t, proxyURL+"/v1/chat/completions", body)
	if err != nil {
		t.Fatalf("POST reasoning repair chat: %v", err)
	}
	return resp
}

func readReasoningResponse(t *testing.T, resp *http.Response, stream bool) (reasoningText, contentText string) {
	t.Helper()
	if stream {
		return readReasoningStreamResponse(t, resp)
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, diagnosticBodySnippet(body))
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read reasoning chat body: %v", err)
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content          json.RawMessage `json:"content"`
				Reasoning        string          `json:"reasoning"`
				ReasoningContent string          `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatalf("decode reasoning chat body: %v; body=%s", err, diagnosticBodySnippet(body))
	}
	if len(parsed.Choices) == 0 {
		t.Fatalf("reasoning chat response has no choices: %s", diagnosticBodySnippet(body))
	}
	message := parsed.Choices[0].Message
	reasoning := message.Reasoning
	if reasoning == "" {
		reasoning = message.ReasoningContent
	}
	content, _, err := decodeMultimodalContentText(message.Content)
	if err != nil {
		t.Fatalf("decode reasoning chat content: %v", err)
	}
	return reasoning, content
}

func readReasoningStreamResponse(t *testing.T, resp *http.Response) (reasoningText, contentText string) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, diagnosticBodySnippet(body))
	}
	chunks := readSSEChunks(t, resp.Body)
	if len(chunks) == 0 {
		t.Fatal("no reasoning chat SSE chunks received")
	}
	var reasoning, content strings.Builder
	for _, chunk := range chunks {
		var parsed struct {
			Choices []struct {
				Delta struct {
					Content          json.RawMessage `json:"content"`
					Reasoning        string          `json:"reasoning"`
					ReasoningContent string          `json:"reasoning_content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal([]byte(chunk), &parsed); err != nil {
			t.Fatalf("decode reasoning chat SSE chunk: %v; chunk=%s", err, diagnosticBodySnippet([]byte(chunk)))
		}
		if len(parsed.Choices) == 0 {
			continue
		}
		delta := parsed.Choices[0].Delta
		reasoning.WriteString(delta.Reasoning)
		reasoning.WriteString(delta.ReasoningContent)
		text, _, err := decodeMultimodalContentText(delta.Content)
		if err != nil {
			t.Fatalf("decode reasoning chat SSE content: %v", err)
		}
		content.WriteString(text)
	}
	return reasoning.String(), content.String()
}

func isUsableReasoningText(text string) bool {
	return strings.TrimSpace(text) != "" && isPrintableUTF8(text)
}

func TestIsUsableReasoningText(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		text string
		want bool
	}{
		{name: "empty", text: "", want: false},
		{name: "spaces", text: " \t\n", want: false},
		{name: "unicode whitespace", text: "\u2003", want: false},
		{name: "printable", text: "reasoning", want: true},
		{name: "invalid UTF-8", text: string([]byte{0xff}), want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isUsableReasoningText(tc.text); got != tc.want {
				t.Fatalf("isUsableReasoningText(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}
