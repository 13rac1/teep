package e2ee

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type nearEncryptFunc = func([]byte, NearModelKey) ([]byte, *NearCloudSession, error)

// TestNearCloudEncryptorsRefuseMalformedFields checks that each NearCloud
// request encryptor refuses a request whose field has a shape that the
// encryptor cannot encrypt, names the field in the error, and returns no
// body and no session.
func TestNearCloudEncryptorsRefuseMalformedFields(t *testing.T) {
	pubHex, _ := ed25519KeyPairHex(t)
	chat := EncryptChatMessagesNearCloud
	for _, tc := range []struct {
		name    string
		encrypt nearEncryptFunc
		body    string
		want    string
	}{
		{"chat body is not an object", chat, `[1]`, "parse body"},
		{"chat without messages", chat, `{"model":"m"}`, "parse messages"},
		{"chat messages is not an array", chat, `{"messages":"x"}`, "parse messages"},
		{"chat content is a number", chat, `{"messages":[{"role":"user","content":5}]}`, "message 0 content"},
		{"chat reasoning_content is a number", chat, `{"messages":[{"role":"a","content":"x","reasoning_content":5}]}`, "message 0 reasoning_content"},
		{"chat reasoning is a number", chat, `{"messages":[{"role":"a","content":"x","reasoning":5}]}`, "message 0 reasoning"},
		{"chat refusal is a number", chat, `{"messages":[{"role":"a","content":"x","refusal":5}]}`, "message 0 refusal"},
		{"chat name is a number", chat, `{"messages":[{"role":"a","content":"x","name":5}]}`, "message 0 name"},
		{"chat audio is a string", chat, `{"messages":[{"role":"a","content":"x","audio":"y"}]}`, "message 0 audio"},
		{"chat audio data is a number", chat, `{"messages":[{"role":"a","content":"x","audio":{"data":5}}]}`, "message 0 audio.data"},
		{"chat tool_calls is an object", chat, `{"messages":[{"role":"a","content":"x","tool_calls":{}}]}`, "message 0 tool_calls"},
		{"chat tool call function is a string", chat, `{"messages":[{"role":"a","content":"x","tool_calls":[{"function":"f"}]}]}`, "tool_calls[0].function"},
		{"chat tool call name is a number", chat, `{"messages":[{"role":"a","content":"x","tool_calls":[{"function":{"name":5}}]}]}`, "tool_calls[0].function.name"},
		{"chat tool call arguments is a number", chat, `{"messages":[{"role":"a","content":"x","tool_calls":[{"function":{"arguments":5}}]}]}`, "tool_calls[0].function.arguments"},
		{"chat function_call name is a number", chat, `{"messages":[{"role":"a","content":"x","function_call":{"name":5}}]}`, "function_call.name"},
		{"chat function_call arguments is a number", chat, `{"messages":[{"role":"a","content":"x","function_call":{"arguments":5}}]}`, "function_call.arguments"},
		{"chat tools is an object", chat, `{"messages":[{"role":"a","content":"x"}],"tools":{}}`, "parse tools"},
		{"chat tool function is a string", chat, `{"messages":[{"role":"a","content":"x"}],"tools":[{"function":"f"}]}`, "parse tools[0].function"},
		{"chat tool function name is a number", chat, `{"messages":[{"role":"a","content":"x"}],"tools":[{"function":{"name":5}}]}`, "tools[0].function.name"},
		{"chat tool function description is a number", chat, `{"messages":[{"role":"a","content":"x"}],"tools":[{"function":{"description":5}}]}`, "tools[0].function.description"},
		{"chat tool_choice function is a string", chat, `{"messages":[{"role":"a","content":"x"}],"tool_choice":{"function":"f"}}`, "parse tool_choice.function"},
		{"chat tool_choice function name is a number", chat, `{"messages":[{"role":"a","content":"x"}],"tool_choice":{"function":{"name":5}}}`, "tool_choice.function.name"},
		{"chat top-level function_call name is a number", chat, `{"messages":[{"role":"a","content":"x"}],"function_call":{"name":5}}`, "function_call.name"},
		{"image body is not an object", EncryptImagePromptNearCloud, `[1]`, "parse body"},
		{"embeddings body is not an object", EncryptEmbeddingsNearCloud, `[1]`, "parse body"},
		{"embeddings array holds null", EncryptEmbeddingsNearCloud, `{"input":[null]}`, "unsupported embeddings input element type"},
		{"rerank body is not an object", EncryptRerankNearCloud, `[1]`, "parse body"},
		{"rerank query is a number", EncryptRerankNearCloud, `{"query":5,"documents":["a"]}`, "query:"},
		{"rerank documents is a string", EncryptRerankNearCloud, `{"query":"q","documents":"a"}`, "parse documents"},
		{"rerank document text is a number", EncryptRerankNearCloud, `{"query":"q","documents":[{"text":5}]}`, "encrypt document 0 text"},
		{"score body is not an object", EncryptScoreNearCloud, `[1]`, "parse body"},
		{"score text_1 is a number", EncryptScoreNearCloud, `{"text_1":5,"text_2":"b"}`, "text_1:"},
		{"score text_2 is a number", EncryptScoreNearCloud, `{"text_1":"a","text_2":5}`, "text_2:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, session, err := tc.encrypt([]byte(tc.body), testNearModelKey(t, pubHex))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if out != nil || session != nil {
				t.Fatalf("got body %d bytes and session %v with an error", len(out), session != nil)
			}
		})
	}
}

// TestNearCloudEncryptorsRefuseUnsetModelKey checks that an encryptor refuses
// the zero model key and returns no body and no session.
func TestNearCloudEncryptorsRefuseUnsetModelKey(t *testing.T) {
	for name, encrypt := range map[string]nearEncryptFunc{
		"chat":        EncryptChatMessagesNearCloud,
		"embeddings":  EncryptEmbeddingsNearCloud,
		"rerank":      EncryptRerankNearCloud,
		"score":       EncryptScoreNearCloud,
		"image":       EncryptImagePromptNearCloud,
		"completions": EncryptCompletionsNearCloud,
	} {
		t.Run(name, func(t *testing.T) {
			out, session, err := encrypt([]byte(`{"messages":[],"prompt":"p"}`), NearModelKey{})
			if err == nil || !strings.Contains(err.Error(), "set model key ed25519") {
				t.Fatalf("error = %v, want set model key failure", err)
			}
			if out != nil || session != nil {
				t.Fatal("encryptor returned a body or session with the zero model key")
			}
		})
	}
}

// TestEncryptCompletionsNearCloudRefusesBadPrompt checks the completions
// shapes that carry no encryptable text.
func TestEncryptCompletionsNearCloudRefusesBadPrompt(t *testing.T) {
	pubHex, _ := ed25519KeyPairHex(t)
	for name, tc := range map[string]struct{ body, want string }{
		"prompt is a number":          {`{"prompt":5}`, "prompt is not a string"},
		"prompt array holds a number": {`{"prompt":["a",5]}`, "prompt[1] is not a string"},
		"prompt array is empty":       {`{"prompt":[]}`, "empty prompt array"},
		"prompt is missing":           {`{"model":"m"}`, "missing prompt"},
		"prompt is null":              {`{"prompt":null}`, "missing prompt"},
		"body is not an object":       {`[1]`, "parse body"},
	} {
		t.Run(name, func(t *testing.T) {
			out, session, err := EncryptCompletionsNearCloud([]byte(tc.body), testNearModelKey(t, pubHex))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if out != nil || session != nil {
				t.Fatal("encryptor returned a body or session with an error")
			}
		})
	}
}

// TestDecryptXChaCha20WithAADRefusesBadCiphertext checks the refusal paths of
// the decryptor: wrong associated data, a flipped ciphertext bit, and an
// all-zero ephemeral public key (a low-order point).
func TestDecryptXChaCha20WithAADRefusesBadCiphertext(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("label")
	ct, err := EncryptXChaCha20WithAAD([]byte("secret"), priv.PublicKey(), aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptXChaCha20WithAAD(ct, priv, []byte("other")); err == nil || err.Error() != "authentication failed" {
		t.Fatalf("wrong AAD: error = %v, want authentication failed", err)
	}
	raw, err := hex.DecodeString(ct)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 1
	if _, err := DecryptXChaCha20WithAAD(hex.EncodeToString(tampered), priv, aad); err == nil || err.Error() != "authentication failed" {
		t.Fatalf("tampered ciphertext: error = %v, want authentication failed", err)
	}
	zeroEph := append([]byte(nil), raw...)
	clear(zeroEph[:32])
	if _, err := DecryptXChaCha20WithAAD(hex.EncodeToString(zeroEph), priv, aad); err == nil || !strings.Contains(err.Error(), "x25519 ecdh") {
		t.Fatalf("low-order ephemeral key: error = %v, want x25519 ecdh failure", err)
	}
}

// TestEncryptXChaCha20WithAADRefusesLowOrderRecipientKey checks that
// encryption to the all-zero X25519 public key fails.
func TestEncryptXChaCha20WithAADRefusesLowOrderRecipientKey(t *testing.T) {
	pub, err := ecdh.X25519().NewPublicKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptXChaCha20WithAAD([]byte("x"), pub, nil); err == nil || !strings.Contains(err.Error(), "x25519 ecdh") {
		t.Fatalf("error = %v, want x25519 ecdh failure", err)
	}
}

// TestBoundBodyRefusesSessionWithoutEncryptedField checks that boundBody
// returns ErrNoEncryptedField, no body and no session when nothing was
// encrypted.
func TestBoundBodyRefusesSessionWithoutEncryptedField(t *testing.T) {
	session := testNearCloudSession(t)
	out, got, err := boundBody(map[string]json.RawMessage{}, session)
	if !errors.Is(err, ErrNoEncryptedField) || out != nil || got != nil {
		t.Fatalf("got %v %v %v, want ErrNoEncryptedField", out, got, err)
	}
}
