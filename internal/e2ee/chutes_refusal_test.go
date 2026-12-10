package e2ee

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// sealChutesRaw encrypts data with ChaCha20-Poly1305 under key and returns
// nonce || ciphertext, as the Chutes payload wire format, without gzip.
func sealChutesRaw(t *testing.T, key, data []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(nonce, nonce, data, nil)
}

// TestDecryptPayloadChaCha20RefusesBadGzip checks that a payload that
// authenticates but does not hold a complete gzip stream fails, with no
// plaintext.
func TestDecryptPayloadChaCha20RefusesBadGzip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(bytes.Repeat([]byte("abcdefgh"), 1000)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	truncated := buf.Bytes()[:buf.Len()/2]

	for _, tc := range []struct {
		name string
		data []byte
		want string
	}{
		{"not gzip", []byte("plain text, not gzip"), "gzip reader"},
		{"truncated gzip", truncated, "gzip decompress"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := decryptPayloadChaCha20(sealChutesRaw(t, key, tc.data), key)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != nil {
				t.Fatalf("out = %q, err = %v; want error containing %q", out, err, tc.want)
			}
		})
	}
}

// TestDecryptStreamChunkChutesRefusesTamperedChunk checks that a stream chunk
// with a changed byte, or under another key, fails authentication.
func TestDecryptStreamChunkChutesRefusesTamperedChunk(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	chunk := sealChutesRaw(t, key, []byte("data"))
	got, err := DecryptStreamChunkChutes(chunk, key)
	if err != nil || string(got) != "data" {
		t.Fatalf("valid chunk: %q, %v", got, err)
	}
	tampered := append([]byte(nil), chunk...)
	tampered[len(tampered)-1] ^= 1
	otherKey := append([]byte(nil), key...)
	otherKey[0] ^= 1
	for name, tc := range map[string]struct {
		chunk, key []byte
	}{
		"tampered":  {tampered, key},
		"other key": {chunk, otherKey},
	} {
		out, err := DecryptStreamChunkChutes(tc.chunk, tc.key)
		if err == nil || err.Error() != "stream authentication failed" || out != nil {
			t.Errorf("%s: out = %q, err = %v; want stream authentication failed", name, out, err)
		}
	}
}

// TestSetModelKeyMLKEMRefusesInvalidEncapsulationKey checks that a key of the
// right size whose coefficients are out of range does not become the model
// key.
func TestSetModelKeyMLKEMRefusesInvalidEncapsulationKey(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	invalid := bytes.Repeat([]byte{0xff}, mlkem.EncapsulationKeySize768)
	err = session.SetModelKeyMLKEM(base64.StdEncoding.EncodeToString(invalid))
	if err == nil || !strings.Contains(err.Error(), "ml-kem-768 public key invalid") || session.modelMLKEMPub != nil {
		t.Fatalf("err = %v, key set = %v; want an invalid-key error and no key", err, session.modelMLKEMPub != nil)
	}
}

// TestRelayStreamChutesReportsFailureAfterHeaders checks that a failure
// after the first decrypted chunk keeps the chunk, ends the stream with an
// SSE error event, writes no [DONE], and returns ErrDecryptionFailed.
func TestRelayStreamChutesReportsFailureAfterHeaders(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tail     func(t *testing.T, streamKey []byte) string
		wantSSE  string
		wantWrap string
	}{
		{"unparseable event", func(*testing.T, []byte) string { return "data: {\n\n" }, "unparseable event", "parse event"},
		{"tampered chunk", func(t *testing.T, key []byte) string {
			t.Helper()
			enc, err := encryptStreamChunkChutes([]byte("second"), key)
			if err != nil {
				t.Fatal(err)
			}
			enc[len(enc)-1] ^= 1
			ev, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(enc)})
			return fmt.Sprintf("data: %s\n\n", ev)
		}, "decryption failed", "chunk"},
		{"server E2E error", func(*testing.T, []byte) string { return "data: {\"e2e_error\":\"boom\"}\n\n" }, "server-side E2E error", "server-side E2E error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			session, err := NewChutesSession()
			if err != nil {
				t.Fatal(err)
			}
			defer session.Zero()
			kemCtB64, streamKey := simulateServerStreamInit(t, session)
			stream := strings.TrimSuffix(buildChutesSSE(t, kemCtB64, streamKey, []string{"first"}), "data: [DONE]\n\n") + tc.tail(t, streamKey)

			rec := httptest.NewRecorder()
			_, err = RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(stream), session)
			if !errors.Is(err, ErrDecryptionFailed) || !strings.Contains(err.Error(), tc.wantWrap) {
				t.Fatalf("err = %v, want ErrDecryptionFailed containing %q", err, tc.wantWrap)
			}
			body := rec.Body.String()
			if !strings.HasPrefix(body, "first") || !strings.Contains(body, "event: error") || !strings.Contains(body, tc.wantSSE) || strings.Contains(body, "[DONE]") {
				t.Fatalf("body = %q", body)
			}
		})
	}
}
