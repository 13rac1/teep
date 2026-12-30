package e2ee

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// newNearTestSession returns a NEAR cloud session and a function that
// encrypts a plaintext to its client key, as the NEAR backend does.
func newNearTestSession(t *testing.T) (session *NearCloudSession, encrypt func(string) string) {
	t.Helper()
	session, err := NewNearCloudSession()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(session.Zero)
	return session, func(plaintext string) string {
		t.Helper()
		ct, err := EncryptXChaCha20([]byte(plaintext), session.x25519Priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return ct
	}
}

func marshalBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// NEAR serializes a number or an array to JSON before it encrypts it, so the
// ciphertext of such a field is never empty. An empty string in one of these
// fields is refused, and the error wraps ErrDecryptionFailed so the proxy
// removes the authorization it used.
func TestNearRefusesEmptyStringInEncryptedValueField(t *testing.T) {
	session, encrypt := newNearTestSession(t)
	chatWithBytes := func(bytesValue any) map[string]any {
		return map[string]any{"choices": []map[string]any{{
			"index":   0,
			"message": map[string]any{"role": "assistant", "content": encrypt("ok")},
			"logprobs": map[string]any{"content": []map[string]any{{
				"token": encrypt("ok"),
				"bytes": bytesValue,
			}}},
		}}}
	}
	for _, tc := range []struct {
		name     string
		endpoint EndpointType
		body     map[string]any
		want     string
	}{
		{"embedding", EndpointEmbeddings, map[string]any{
			"data": []map[string]any{{"index": 0, "embedding": ""}},
		}, "data[0].embedding: empty string"},
		{"rerank relevance_score", EndpointRerank, map[string]any{
			"results": []map[string]any{{"index": 0, "document": map[string]any{"text": encrypt("first")}, "relevance_score": ""}},
		}, "results[0].relevance_score: empty string"},
		{"top-level score on embeddings", EndpointEmbeddings, map[string]any{
			"data":  []map[string]any{{"index": 0, "embedding": encrypt("[0.5]")}},
			"score": "",
		}, "failed: score: empty string"},
		{"logprobs bytes", EndpointChat, chatWithBytes(""), "choice[0].logprobs.content[0].bytes: empty string"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := DecryptNonStreamResponseForEndpoint(marshalBody(t, tc.body), session, tc.endpoint)
			if !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v (output %s); want an ErrDecryptionFailed error containing %q", err, out, tc.want)
			}
		})
	}

	// Control: the same logprobs body with encrypted bytes decrypts.
	if _, err := DecryptNonStreamResponseForEndpoint(marshalBody(t, chatWithBytes(encrypt("[111,107]"))), session, EndpointChat); err != nil {
		t.Fatalf("encrypted logprobs bytes: %v", err)
	}

	// A stream chunk reaches the same check.
	chunk := map[string]any{"choices": []map[string]any{{
		"index":    0,
		"delta":    map[string]any{"content": encrypt("ok")},
		"logprobs": map[string]any{"content": []map[string]any{{"token": encrypt("ok"), "bytes": ""}}},
	}}}
	_, err := DecryptSSEChunk(string(marshalBody(t, chunk)), session, EndpointChat)
	if want := "choice[0].logprobs.content[0].bytes: empty string"; !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), want) {
		t.Fatalf("stream chunk: error %v; want an ErrDecryptionFailed error containing %q", err, want)
	}
}

// NEAR sends an empty string unencrypted for a string field that was empty,
// so an empty document.text is accepted and returned as it is.
func TestNearAcceptsEmptyStringInEncryptedStringField(t *testing.T) {
	session, encrypt := newNearTestSession(t)
	body := marshalBody(t, map[string]any{"results": []map[string]any{{
		"index": 0, "document": map[string]any{"text": ""}, "relevance_score": encrypt("0.5"),
	}}})
	out, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointRerank)
	if err != nil {
		t.Fatalf("empty document.text: %v", err)
	}
	var got struct {
		Results []struct {
			Document struct {
				Text string `json:"text"`
			} `json:"document"`
			RelevanceScore float64 `json:"relevance_score"`
		} `json:"results"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 1 || got.Results[0].Document.Text != "" || got.Results[0].RelevanceScore != 0.5 {
		t.Fatalf("output %s; want an empty document.text and relevance_score 0.5", out)
	}
}

// NEAR encrypts the top-level score of a /v1/score response and sends
// data[].score as plaintext. The two fields have separate policy paths, so the
// plaintext rule for data[].score does not apply to the top-level score.
func TestNearScoreEndpointTopLevelScoreRequiresEncryption(t *testing.T) {
	session, encrypt := newNearTestSession(t)
	for _, tc := range []struct {
		name  string
		score any
	}{
		{"plaintext number", 0.5},
		{"empty string", ""},
		{"null", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := marshalBody(t, map[string]any{"score": tc.score})
			out, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointScore)
			if want := "failed: score: "; !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), want) {
				t.Fatalf("error %v (output %s); want an ErrDecryptionFailed error containing %q", err, out, want)
			}
		})
	}

	for _, plaintext := range []string{`"0.5"`, `{"score":0.5}`, "null", "[0.5]"} {
		body := marshalBody(t, map[string]any{"score": encrypt(plaintext)})
		out, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointScore)
		if want := "score: decrypted value is not a number"; !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), want) {
			t.Fatalf("decrypted %s: error %v (output %s); want an ErrDecryptionFailed error containing %q", plaintext, err, out, want)
		}
	}

	// The field is optional.
	if _, err := DecryptNonStreamResponseForEndpoint(marshalBody(t, map[string]any{"object": "list"}), session, EndpointScore); err != nil {
		t.Fatalf("response without a top-level score: %v", err)
	}

	out, err := DecryptNonStreamResponseForEndpoint(marshalBody(t, map[string]any{"score": encrypt("0.5")}), session, EndpointScore)
	if err != nil {
		t.Fatalf("encrypted top-level score: %v", err)
	}
	var top struct {
		Score float64 `json:"score"`
	}
	if err := json.Unmarshal(out, &top); err != nil || top.Score != 0.5 {
		t.Fatalf("output %s (%v); want score 0.5", out, err)
	}

	plainData := marshalBody(t, map[string]any{"data": []map[string]any{{"index": 0, "score": 0.5}}})
	out, err = DecryptNonStreamResponseForEndpoint(plainData, session, EndpointScore)
	if err != nil {
		t.Fatalf("plaintext data[].score: %v", err)
	}
	var data struct {
		Data []struct {
			Score float64 `json:"score"`
		} `json:"data"`
	}
	if err := json.Unmarshal(out, &data); err != nil || len(data.Data) != 1 || data.Data[0].Score != 0.5 {
		t.Fatalf("output %s (%v); want data[0].score 0.5", out, err)
	}
}

// A missing structural field or wrong-type document container fails the
// request closed as a response schema error without wrapping
// ErrDecryptionFailed, so the proxy keeps the shared authorization and does
// not start a negative-cache cooldown for other clients.
func TestNearMissingStructuralFieldIsSchemaError(t *testing.T) {
	session, encrypt := newNearTestSession(t)
	score := encrypt("0.5")
	for _, tc := range []struct {
		name     string
		endpoint EndpointType
		body     map[string]any
		want     string
	}{
		{"embedding missing", EndpointEmbeddings, map[string]any{
			"data": []map[string]any{{"index": 0}},
		}, "data[0].embedding: missing"},
		{"document missing", EndpointRerank, map[string]any{
			"results": []map[string]any{{"index": 0, "relevance_score": score}},
		}, "results[0].document: missing"},
		{"document not an object", EndpointRerank, map[string]any{
			"results": []map[string]any{{"index": 0, "document": "text", "relevance_score": score}},
		}, "results[0].document: expected object"},
		{"document text missing", EndpointRerank, map[string]any{
			"results": []map[string]any{{"index": 0, "document": map[string]any{}, "relevance_score": score}},
		}, "results[0].document.text: missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecryptNonStreamResponseForEndpoint(marshalBody(t, tc.body), session, tc.endpoint)
			if err == nil || errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v; want an error containing %q that does not wrap ErrDecryptionFailed", err, tc.want)
			}
		})
	}
}

// A container of encrypted fields with the wrong type is a response schema
// error, not an encryption-policy failure: the error does not wrap
// ErrDecryptionFailed, and the proxy keeps the authorization.
func TestNearWrongTypeContainerIsSchemaError(t *testing.T) {
	session, _ := newNearTestSession(t)
	body := marshalBody(t, map[string]any{"choices": []map[string]any{{
		"index":   0,
		"message": map[string]any{"role": "assistant", "content": []any{"part"}},
	}}})
	_, err := DecryptNonStreamResponseForEndpoint(body, session, EndpointChat)
	if want := "content[0]: expected object"; err == nil || errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), want) {
		t.Fatalf("error %v; want an error containing %q that does not wrap ErrDecryptionFailed", err, want)
	}
}
