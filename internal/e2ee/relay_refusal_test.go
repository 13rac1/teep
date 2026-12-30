package e2ee

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// nearResponseEncryptor returns a function that encrypts a response field for
// the NearCloud session, as the model server does.
func nearResponseEncryptor(t *testing.T, session *NearCloudSession) func(string) string {
	t.Helper()
	pubBytes, err := hex.DecodeString(session.ClientEd25519PubHex())
	if err != nil {
		t.Fatal(err)
	}
	x25519Pub, err := Ed25519PubToX25519(pubBytes)
	if err != nil {
		t.Fatal(err)
	}
	return func(plaintext string) string {
		ct, err := EncryptXChaCha20([]byte(plaintext), x25519Pub)
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
}

// TestNearCloudResponseRefusesMalformedOrPlaintextFields checks that a
// NearCloud session refuses a non-stream response in which a field that the
// policy requires encrypted is plaintext, or has the wrong shape.
func TestNearCloudResponseRefusesMalformedOrPlaintextFields(t *testing.T) {
	session := testNearCloudSessionForRegression(t)
	enc := nearResponseEncryptor(t, session)
	chatMsg := func(msg string) string {
		return `{"choices":[{"message":` + msg + `}]}`
	}
	for _, tc := range []struct {
		name     string
		endpoint EndpointType
		body     string
		want     string
	}{
		{"choices is an object", EndpointChat, `{"choices":{}}`, "parse choices"},
		{"message is a string", EndpointChat, chatMsg(`"x"`), "parse choice[0].message"},
		{"content is a number", EndpointChat, chatMsg(`{"content":5}`), "expected encrypted string or content-part array, got number"},
		{"content part text is plaintext", EndpointChat, chatMsg(`{"content":[{"type":"text","text":"plain"}]}`), "content[0].text"},
		{"content part is a string", EndpointChat, chatMsg(`{"content":["plain"]}`), "content[0]: expected object, got string"},
		{"audio is a string", EndpointChat, chatMsg(`{"audio":"x"}`), "audio: parse object"},
		{"audio data is plaintext", EndpointChat, chatMsg(`{"audio":{"data":"plain"}}`), "audio.data"},
		{"tool_calls is an object", EndpointChat, chatMsg(`{"tool_calls":{}}`), "tool_calls: parse array"},
		{"tool call function is a string", EndpointChat, chatMsg(`{"tool_calls":[{"function":"f"}]}`), "tool_calls[0].function: parse object"},
		{"tool call name is plaintext", EndpointChat, chatMsg(`{"tool_calls":[{"function":{"name":"plain"}}]}`), "tool_calls[0].function.name"},
		{"function_call arguments is plaintext", EndpointChat, chatMsg(`{"function_call":{"arguments":"plain"}}`), "function_call.arguments"},
		{"logprobs content is an object", EndpointChat, `{"choices":[{"message":{},"logprobs":{"content":{}}}]}`, "logprobs.content: parse array"},
		{"logprobs token is plaintext", EndpointChat, `{"choices":[{"message":{},"logprobs":{"content":[{"token":"plain"}]}}]}`, "logprobs.content[0].token"},
		{"logprobs top_logprobs is an object", EndpointChat, `{"choices":[{"message":{},"logprobs":{"content":[{"top_logprobs":{}}]}}]}`, "top_logprobs: parse array"},
		{"logprobs nested token is plaintext", EndpointChat, `{"choices":[{"message":{},"logprobs":{"refusal":[{"top_logprobs":[{"token":"plain"}]}]}}]}`, "top_logprobs[0].token"},
		{"image data is an object", EndpointImages, `{"data":{}}`, "parse data as image array"},
		{"image b64_json is plaintext", EndpointImages, `{"data":[{"b64_json":"plain"}]}`, "data[0].b64_json"},
		{"embedding is missing", EndpointEmbeddings, `{"data":[{"index":0}]}`, "data[0].embedding: missing"},
		{"embedding is plaintext", EndpointEmbeddings, `{"data":[{"embedding":[1,2]}]}`, "data[0].embedding"},
		{"rerank results is an object", EndpointRerank, `{"results":{}}`, "parse results"},
		{"rerank document is missing", EndpointRerank, `{"results":[{"index":0}]}`, "results[0].document: missing"},
		{"rerank document is a string", EndpointRerank, `{"results":[{"document":"d"}]}`, "results[0].document: expected object"},
		{"rerank document has no text", EndpointRerank, `{"results":[{"document":{}}]}`, "results[0].document.text: missing"},
		{"rerank document text is plaintext", EndpointRerank, `{"results":[{"document":{"text":"plain"},"relevance_score":"` + enc("0.5") + `"}]}`, "results[0].document.text"},
		{"rerank score is missing", EndpointRerank, `{"results":[{"document":null}]}`, "results[0].relevance_score: missing"},
		{"rerank score decrypts to a string", EndpointRerank, `{"results":[{"document":null,"relevance_score":"` + enc(`"high"`) + `"}]}`, "decrypted value is not a number"},
		{"rerank score decrypts to null", EndpointRerank, `{"results":[{"document":null,"relevance_score":"` + enc("null") + `"}]}`, "decrypted value is not a number"},
		{"completions choice has no text", EndpointCompletions, `{"choices":[{"index":0}]}`, "choice[0] has no text"},
		{"completions choice carries logprobs", EndpointCompletions, `{"choices":[{"text":"` + enc("x") + `","logprobs":{"tokens":[]}}]}`, "choice[0].logprobs is not covered by E2EE"},
		{"completions text is plaintext", EndpointCompletions, `{"choices":[{"text":"plain"}]}`, "choice[0].text"},
		{"stray top-level score is plaintext", EndpointChat, `{"score":0.5}`, "score"},
		{"endpoint is unsupported", EndpointSpeech, `{}`, "unsupported endpoint type"},
		{"endpoint is empty", "", `{}`, "endpoint type is required"},
		{"body is not an object", EndpointChat, `[1]`, "parse response JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := DecryptNonStreamResponseForEndpoint([]byte(tc.body), session, tc.endpoint)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if out != nil {
				t.Fatalf("returned %d bytes with an error", len(out))
			}
		})
	}
}

// TestNearCloudResponseDecryptsNestedFields checks that the decryptor
// replaces each encrypted nested field with its plaintext, skips null
// members, and leaves a string function_call unchanged.
func TestNearCloudResponseDecryptsNestedFields(t *testing.T) {
	session := testNearCloudSessionForRegression(t)
	enc := nearResponseEncryptor(t, session)
	body := fmt.Sprintf(`{"choices":[{"message":{
		"role":"assistant",
		"content":[null,{"type":"text","text":%q},{"type":"image","text":null}],
		"audio":{"data":%q},
		"tool_calls":[{"function":null},{"function":{"name":%q,"arguments":%q}}],
		"function_call":"auto"},
		"logprobs":{"content":[{"token":%q,"bytes":%q,"top_logprobs":[{"token":%q}]}],"refusal":null}}]}`,
		enc("hello"), enc("AUDIO"), enc("get_weather"), enc(`{"a":1}`), enc("tok"), enc("[1,2]"), enc("alt"))
	out, err := DecryptNonStreamResponseForEndpoint([]byte(body), session, EndpointChat)
	if err != nil {
		t.Fatalf("DecryptNonStreamResponseForEndpoint: %v", err)
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content      []map[string]any `json:"content"`
				Audio        map[string]any   `json:"audio"`
				ToolCalls    []map[string]any `json:"tool_calls"`
				FunctionCall string           `json:"function_call"`
			} `json:"message"`
			Logprobs struct {
				Content []struct {
					Token   string           `json:"token"`
					Bytes   []int            `json:"bytes"`
					TopLogs []map[string]any `json:"top_logprobs"`
				} `json:"content"`
			} `json:"logprobs"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("unmarshal %s: %v", out, err)
	}
	msg := resp.Choices[0].Message
	if len(msg.Content) != 3 || msg.Content[0] != nil || msg.Content[1]["text"] != "hello" || msg.Content[2]["text"] != nil {
		t.Errorf("content = %v", msg.Content)
	}
	if msg.Audio["data"] != "AUDIO" {
		t.Errorf("audio = %v", msg.Audio)
	}
	if msg.ToolCalls[0]["function"] != nil {
		t.Errorf("null function changed: %v", msg.ToolCalls[0])
	}
	fn, _ := msg.ToolCalls[1]["function"].(map[string]any)
	if fn["name"] != "get_weather" || fn["arguments"] != `{"a":1}` {
		t.Errorf("tool call function = %v", fn)
	}
	if msg.FunctionCall != "auto" {
		t.Errorf("function_call = %q, want auto", msg.FunctionCall)
	}
	lp := resp.Choices[0].Logprobs.Content[0]
	if lp.Token != "tok" || len(lp.Bytes) != 2 || lp.TopLogs[0]["token"] != "alt" {
		t.Errorf("logprobs = %+v", lp)
	}
}

// TestDecryptSSEChunkRefusesMalformedChunks checks the refusal of a chunk
// that has an error event, a wrong shape, or an E2EE v2 session on a
// non-chat endpoint.
func TestDecryptSSEChunkRefusesMalformedChunks(t *testing.T) {
	session := testNearCloudSessionForRegression(t)
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"not JSON", `{`, "parse SSE chunk JSON"},
		{"error event", `{"error":{"message":"x"}}`, "upstream SSE error event"},
		{"choices is an object", `{"choices":{}}`, "parse choices array"},
		{"delta is a string", `{"choices":[{"delta":"x"}]}`, "parse delta object"},
		{"delta content is plaintext", `{"choices":[{"delta":{"content":"plain"}}]}`, "delta.content"},
	} {
		t.Run("DecryptSSEChunk "+tc.name, func(t *testing.T) {
			out, err := DecryptSSEChunk(tc.data, session, EndpointChat)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if out != "" {
				t.Fatalf("returned %q with an error", out)
			}
		})
	}
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"not JSON", `{`, "parse SSE chunk JSON"},
		{"error event", `{"error":1}`, "upstream SSE error event"},
		{"choices is an object", `{"choices":{}}`, "parse choices array"},
		{"finish_reason is a number", `{"choices":[{"finish_reason":5,"delta":{}}]}`, "parse finish reason"},
		{"delta is a string", `{"choices":[{"delta":"x"}]}`, "parse delta object"},
		{"delta content is plaintext", `{"choices":[{"delta":{"content":"plain"}}]}`, "delta.content"},
		{"tool_calls is an object", `{"choices":[{"delta":{"tool_calls":{}}}]}`, "tool_calls: parse array"},
	} {
		t.Run("decryptSSEChunkContent "+tc.name, func(t *testing.T) {
			fields, _, err := decryptSSEChunkContent(tc.data, session, EndpointChat)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if fields != nil {
				t.Fatalf("returned fields %v with an error", fields)
			}
		})
	}
}

// TestDecryptSSEChunkContentReturnsDecryptedFieldsAndMetadata checks the
// fields and metadata that decryptSSEChunkContent returns for one chunk, and
// the empty result for a chunk without choices or delta.
func TestDecryptSSEChunkContentReturnsDecryptedFieldsAndMetadata(t *testing.T) {
	session := testNearCloudSessionForRegression(t)
	enc := nearResponseEncryptor(t, session)
	data := fmt.Sprintf(`{"choices":[{"finish_reason":"stop","delta":{"role":"assistant","content":%q,"refusal":""}}]}`, enc("hi"))
	fields, meta, err := decryptSSEChunkContent(data, session, EndpointChat)
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 1 || fields["content"] != "hi" || meta.FinishReason != "stop" {
		t.Fatalf("fields = %v, meta = %+v", fields, meta)
	}
	for _, data := range []string{`{}`, `{"choices":[]}`, `{"choices":[{"finish_reason":"length"}]}`} {
		fields, _, err := decryptSSEChunkContent(data, session, EndpointChat)
		if err != nil || len(fields) != 0 {
			t.Errorf("chunk %s: fields = %v, error = %v; want no fields", data, fields, err)
		}
	}
}

// TestDecryptSSEChunkContentRefusesUnchangedCiphertext checks that a session
// that returns its input as plaintext does not pass a ciphertext through as
// content.
func TestDecryptSSEChunkContentRefusesUnchangedCiphertext(t *testing.T) {
	session := testNearCloudSessionForRegression(t)
	enc := nearResponseEncryptor(t, session)
	ct := enc("hi")
	echo := &echoDecryptor{NearCloudSession: session}
	data := fmt.Sprintf(`{"choices":[{"delta":{"content":%q}}]}`, ct)
	fields, _, err := decryptSSEChunkContent(data, echo, EndpointChat)
	if !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), "unchanged ciphertext") || fields != nil {
		t.Fatalf("fields = %v, error = %v; want unchanged ciphertext refusal", fields, err)
	}
}

// echoDecryptor claims that every chunk is encrypted and returns the chunk as
// its own plaintext, so decryption leaves the ciphertext in place.
type echoDecryptor struct{ *NearCloudSession }

func (*echoDecryptor) IsEncryptedChunk(string) bool { return true }

func (*echoDecryptor) Decrypt(ct string) ([]byte, error) { return []byte(ct), nil }
