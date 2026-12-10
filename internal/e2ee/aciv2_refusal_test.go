package e2ee

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// TestACIv2DecryptChunkRefusesMalformedChoices checks that DecryptChunk
// refuses a choice or delta of the wrong shape, a ciphertext that the field
// path does not authenticate, and a value that is not a ciphertext.
func TestACIv2DecryptChunkRefusesMalformedChoices(t *testing.T) {
	g := newACIv2Gateway(t)
	s := g.session()
	ct := g.encryptResponse(s, "id-1", "choices.0.delta.content", "secret")
	tampered := []byte(ct)
	// Change the last hex digit: the AES-GCM tag no longer matches.
	if tampered[len(tampered)-1] == '0' {
		tampered[len(tampered)-1] = '1'
	} else {
		tampered[len(tampered)-1] = '0'
	}
	for _, tc := range []struct {
		name  string
		chunk map[string]any
		want  string
	}{
		{"choices is a string", map[string]any{"id": "id-1", "choices": "x"}, "parse choices array"},
		{"choice is null", map[string]any{"id": "id-1", "choices": []any{nil}}, "choices.0 is not an object"},
		{"index is a string", map[string]any{"id": "id-1", "choices": []any{map[string]any{"index": "a", "delta": map[string]any{}}}}, "index is not a non-negative integer"},
		{"index is fractional", map[string]any{"id": "id-1", "choices": []any{map[string]any{"index": 1.5, "delta": map[string]any{}}}}, "index is not a non-negative integer"},
		{"delta is a string", map[string]any{"id": "id-1", "choices": []any{map[string]any{"delta": "x"}}}, "delta is not an object"},
		{"content is not a ciphertext", map[string]any{"id": "id-1", "choices": []any{map[string]any{"delta": map[string]any{"content": "abcd"}}}}, "not recognised"},
		{"ciphertext is tampered", map[string]any{"id": "id-1", "choices": []any{map[string]any{"delta": map[string]any{"content": string(tampered)}}}}, "decrypt choices.0.delta.content"},
		{"delta has a function call object", map[string]any{"id": "id-1", "choices": []any{map[string]any{"delta": map[string]any{"function_call": map[string]any{"name": "f"}}}}}, "delta.function_call is not encrypted by E2EE v2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := s.DecryptChunk(chunkJSON(t, tc.chunk))
			if !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want ErrDecryptionFailed containing %q", err, tc.want)
			}
		})
	}
}

// TestACIv2DecryptChunkAcceptsChunkWithoutContent checks that a chunk with
// no, null or empty choices, or a choice without delta, passes and decrypts
// no field.
func TestACIv2DecryptChunkAcceptsChunkWithoutContent(t *testing.T) {
	g := newACIv2Gateway(t)
	s := g.session()
	for _, chunk := range []map[string]any{
		{"id": "a"},
		{"id": "a", "choices": nil},
		{"id": "a", "choices": []any{map[string]any{"index": 0}}},
		{"id": "a", "choices": []any{map[string]any{"index": 0, "delta": nil}}},
	} {
		if err := s.DecryptChunk(chunkJSON(t, chunk)); err != nil {
			t.Errorf("chunk %v: %v", chunk, err)
		}
	}
	if s.DecryptedFields() != 0 {
		t.Errorf("DecryptedFields = %d, want 0", s.DecryptedFields())
	}
}

// TestOpenACIv2RefusesBadCiphertext checks each refusal of the field
// decryptor, and that the unmodified ciphertext decrypts.
func TestOpenACIv2RefusesBadCiphertext(t *testing.T) {
	key, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("aad")
	ct, err := sealACIv2([]byte("x"), key.PubKey(), aad)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(ct)
	if err != nil {
		t.Fatal(err)
	}
	badPoint := append([]byte(nil), raw...)
	clear(badPoint[1:65])
	for _, tc := range []struct {
		name, ct, want string
		aad            []byte
	}{
		{"not hex", "zz", "decode hex", aad},
		{"too short", hex.EncodeToString(raw[:92]), "ciphertext too short", aad},
		{"ephemeral key is not a point", hex.EncodeToString(badPoint), "parse ephemeral public key", aad},
		{"associated data differs", ct, "decrypt", []byte("other")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := openACIv2(tc.ct, key, tc.aad)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != nil {
				t.Fatalf("out = %v, err = %v, want error containing %q", out, err, tc.want)
			}
		})
	}
	if out, err := openACIv2(ct, key, aad); err != nil || string(out) != "x" {
		t.Fatalf("valid ciphertext: out = %q, err = %v", out, err)
	}
}

// TestDecryptSSEChunkContentACIv2 checks the content path of an E2EE v2
// session: decrypted fields and finish reason, and the refusal of a non-chat
// endpoint and of a malformed finish reason.
func TestDecryptSSEChunkContentACIv2(t *testing.T) {
	g := newACIv2Gateway(t)
	s := g.session()
	ct := g.encryptResponse(s, "id-1", "choices.0.delta.content", "hello")
	good := `{"id":"id-1","choices":[{"index":0,"finish_reason":"stop","delta":{"role":"assistant","content":"` + ct + `"}}]}`
	fields, meta, err := decryptSSEChunkContent(good, s, EndpointChat)
	if err != nil || len(fields) != 1 || fields["content"] != "hello" || meta.FinishReason != "stop" {
		t.Fatalf("fields = %v, meta = %+v, err = %v", fields, meta, err)
	}
	if fields, _, err := decryptSSEChunkContent(`{"id":"id-1"}`, s, EndpointChat); err != nil || len(fields) != 0 {
		t.Errorf("chunk without choices: fields = %v, err = %v", fields, err)
	}
	if fields, _, err := decryptSSEChunkContent(`{"id":"id-1","choices":[{"index":0}]}`, s, EndpointChat); err != nil || len(fields) != 0 {
		t.Errorf("choice without delta: fields = %v, err = %v", fields, err)
	}
	if _, _, err := decryptSSEChunkContent(good, s, EndpointEmbeddings); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("embeddings endpoint: err = %v, want ErrDecryptionFailed", err)
	}
	if _, _, err := decryptSSEChunkContent(`{"id":"id-1","choices":[{"index":0,"finish_reason":5}]}`, s, EndpointChat); err == nil || !strings.Contains(err.Error(), "parse finish reason") {
		t.Errorf("numeric finish_reason: err = %v", err)
	}
}

// TestPlaintextChunkContentRefusesMalformedChunk checks the shape errors of
// the reader of an already-decrypted chunk.
func TestPlaintextChunkContentRefusesMalformedChunk(t *testing.T) {
	for _, tc := range []struct{ name, chunk, want string }{
		{"choices is a string", `{"choices":"x"}`, "parse choices array"},
		{"finish_reason is a number", `{"choices":[{"finish_reason":5}]}`, "parse finish reason"},
		{"delta is a string", `{"choices":[{"delta":"x"}]}`, "parse delta object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var full map[string]json.RawMessage
			if err := json.Unmarshal([]byte(tc.chunk), &full); err != nil {
				t.Fatal(err)
			}
			fields, _, err := plaintextChunkContent(full)
			if err == nil || !strings.Contains(err.Error(), tc.want) || fields != nil {
				t.Fatalf("fields = %v, err = %v, want error containing %q", fields, err, tc.want)
			}
		})
	}
}
