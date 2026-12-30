package verify

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/13rac1/teep/internal/e2ee"
	"golang.org/x/crypto/hkdf"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestStandaloneEHBPStreamCompletion(t *testing.T) {
	for _, mode := range []string{"complete", "duplicate_nonce", "conflicting_nonce", "duplicate_error", "missing_201", "truncated", "invalid_tag", "named_error", "provider_error", "null_error", "error_only", "malformed_json"} {
		t.Run(mode, func(t *testing.T) {
			private, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			session, err := e2ee.NewEHBPSession(private.PublicKey().Bytes())
			if err != nil {
				t.Fatal(err)
			}
			defer session.Zero()
			encap, err := hex.DecodeString(session.EncapKeyHex())
			if err != nil {
				t.Fatal(err)
			}
			prefix, failure := "data: {}\n\n", ""
			switch mode {
			case "named_error":
				failure = "event: error\ndata: {}\n\n"
			case "provider_error", "error_only":
				failure = "data: {\"error\":{\"message\":\"private upstream detail\"}}\n\n"
				if mode == "error_only" {
					prefix = ""
				}
			case "null_error":
				failure = "data: {\"error\":null}\n\n"
			case "malformed_json":
				failure = "data: {\n\n"
			}
			body, nonce := encryptCompletionResponse(t, private, encap, [][]byte{[]byte(prefix + failure + "data: [DONE]\n\n"), []byte("\n")})
			switch mode {
			case "truncated":
				body = append(body, 0, 0)
			case "invalid_tag":
				body[len(body)-1] ^= 1
			}
			resp := &http.Response{Header: http.Header{"Ehbp-Response-Nonce": {nonce}}, Body: io.NopCloser(bytes.NewReader(body))}
			switch mode {
			case "duplicate_nonce", "duplicate_error":
				resp.Header.Add("Ehbp-Response-Nonce", nonce)
			case "conflicting_nonce":
				resp.Header.Add("Ehbp-Response-Nonce", "invalid")
			case "missing_201":
				resp.Header.Del("Ehbp-Response-Nonce")
			}
			if mode == "duplicate_error" || mode == "missing_201" {
				resp.StatusCode = http.StatusBadRequest
				if mode == "missing_201" {
					resp.StatusCode = http.StatusCreated
				}
				reader := bytes.NewReader(body)
				resp.Body = io.NopCloser(reader)
				if err := standaloneInferenceError(resp, session, ""); err == nil || reader.Len() != len(body) {
					t.Fatal("standalone probe read a body with invalid nonce headers")
				}
				return
			}
			result := verifyEHBPStreamResponse(resp, session)
			if (result.Err == nil) != (mode == "complete") {
				t.Fatalf("completion error: %v", result.Err)
			}
			if mode == "truncated" && !errors.Is(result.Err, io.ErrUnexpectedEOF) {
				t.Fatalf("lost truncation error: %v", result.Err)
			}
			if mode == "invalid_tag" && !errors.Is(result.Err, e2ee.ErrDecryptionFailed) {
				t.Fatalf("lost authentication error: %v", result.Err)
			}
			if result.Err != nil && strings.Contains(result.Err.Error(), "private upstream detail") {
				t.Fatal("provider error payload exposed")
			}
		})
	}
}

// encryptCompletionResponse is a test helper simulating the server side:
// it derives response keys and encrypts a response body into EHBP chunk framing.
// Returns the encrypted body and the hex-encoded response nonce.
func encryptCompletionResponse(t *testing.T, privKey *ecdh.PrivateKey, encapKey []byte, chunks [][]byte) (encBody []byte, nonceHex string) {
	t.Helper()

	hpkePriv, err := hpke.NewDHKEMPrivateKey(privKey)
	if err != nil {
		t.Fatalf("server NewDHKEMPrivateKey: %v", err)
	}
	recipient, err := hpke.NewRecipient(encapKey, hpkePriv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("ehbp request"))
	if err != nil {
		t.Fatalf("server NewRecipient: %v", err)
	}

	// Generate response nonce.
	responseNonce := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, responseNonce); err != nil {
		t.Fatalf("generate response nonce: %v", err)
	}

	// Derive response AEAD key and nonce (same derivation as client).
	secret, err := recipient.Export("ehbp response", 32)
	defer clear(secret)
	if err != nil {
		t.Fatalf("server Export: %v", err)
	}

	salt := make([]byte, 0, len(encapKey)+len(responseNonce))
	salt = append(salt, encapKey...)
	salt = append(salt, responseNonce...)

	prk := hkdf.Extract(sha256.New, secret, salt)
	defer clear(prk)

	aeadKey := make([]byte, 32)
	defer clear(aeadKey)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("key")), aeadKey); err != nil {
		t.Fatalf("server HKDF expand key: %v", err)
	}
	aeadNonce := make([]byte, 12)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, []byte("nonce")), aeadNonce); err != nil {
		t.Fatalf("server HKDF expand nonce: %v", err)
	}

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		t.Fatalf("server aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("server cipher.NewGCM: %v", err)
	}

	var buf bytes.Buffer
	for i, chunk := range chunks {
		nonce := make([]byte, 12)
		copy(nonce, aeadNonce)
		var counterBuf [8]byte
		binary.BigEndian.PutUint64(counterBuf[:], uint64(i))
		for j := range 8 {
			nonce[4+j] ^= counterBuf[j]
		}

		ct := gcm.Seal(nil, nonce, chunk, nil)
		if err := binary.Write(&buf, binary.BigEndian, uint32(len(ct))); err != nil {
			t.Fatalf("server write chunk length: %v", err)
		}
		buf.Write(ct)
	}

	return buf.Bytes(), hex.EncodeToString(responseNonce)
}
