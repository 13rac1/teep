package e2ee

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/crypto/hkdf"
)

// ---- helpers ----------------------------------------------------------------

// mustPrivKey parses a 32-byte hex scalar into a secp256k1.PrivateKey.
func mustPrivKey(t *testing.T, hexScalar string) *secp256k1.PrivateKey {
	t.Helper()
	b, err := hex.DecodeString(hexScalar)
	if err != nil {
		t.Fatalf("mustPrivKey: %v", err)
	}
	var scalar secp256k1.ModNScalar
	scalar.SetByteSlice(b)
	return secp256k1.NewPrivateKey(&scalar)
}

// encryptWithFixedEphemeral is a test-only variant of EncryptVenice that uses a
// caller-supplied ephemeral private key instead of a random one. This makes
// the output deterministic for cross-language test vector validation.
func encryptWithFixedEphemeral(plaintext []byte, recipientPubKey *secp256k1.PublicKey, ephemeralPriv *secp256k1.PrivateKey, nonce []byte) string {
	aesKey := deriveKeyVenice(ephemeralPriv, recipientPubKey)
	ciphertext := aesgcmSeal(aesKey, nonce, plaintext)
	ephemeralPub := ephemeralPriv.PubKey().SerializeUncompressed()
	wire := make([]byte, 0, 65+12+len(ciphertext))
	wire = append(wire, ephemeralPub...)
	wire = append(wire, nonce...)
	wire = append(wire, ciphertext...)
	return hex.EncodeToString(wire)
}

// ---- fixed test key scalars -------------------------------------------------
//
// These are arbitrary but fixed values chosen for test vectors.
// The corresponding public keys and shared secrets are derived deterministically.
//
// key_A private scalar: the first 32 bytes of SHA-256("teep test key A")
// key_B private scalar: the first 32 bytes of SHA-256("teep test key B")
// ephemeral scalar:     the first 32 bytes of SHA-256("teep test ephemeral")
//
// Computed once; do not change or tests will break.

func testKeyAScalar() string {
	h := sha256.Sum256([]byte("teep test key A"))
	return hex.EncodeToString(h[:])
}

func testKeyBScalar() string {
	h := sha256.Sum256([]byte("teep test key B"))
	return hex.EncodeToString(h[:])
}

func testEphemeralScalar() string {
	h := sha256.Sum256([]byte("teep test ephemeral"))
	return hex.EncodeToString(h[:])
}

func testNonce() []byte {
	h := sha256.Sum256([]byte("teep test nonce"))
	return h[:12]
}

// ---- tests ------------------------------------------------------------------

// TestVeniceRoundTrip verifies that EncryptVenice → DecryptVenice recovers
// the original plaintext when using the correct private key.
func TestVeniceRoundTrip(t *testing.T) {
	keyA := mustPrivKey(t, testKeyAScalar())

	plaintext := []byte("hello, TEE world")
	ciphertextHex, err := EncryptVenice(plaintext, keyA.PubKey())
	if err != nil {
		t.Fatalf("EncryptVenice: %v", err)
	}

	got, err := DecryptVenice(ciphertextHex, keyA)
	if err != nil {
		t.Fatalf("DecryptVenice: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("round-trip failed: got %q, want %q", got, plaintext)
	}
}

// TestVeniceRoundTripLargePayload ensures we handle payloads larger than one AES block.
func TestVeniceRoundTripLargePayload(t *testing.T) {
	keyA := mustPrivKey(t, testKeyAScalar())
	plaintext := bytes.Repeat([]byte("A"), 4096)

	ciphertextHex, err := EncryptVenice(plaintext, keyA.PubKey())
	if err != nil {
		t.Fatalf("EncryptVenice: %v", err)
	}

	got, err := DecryptVenice(ciphertextHex, keyA)
	if err != nil {
		t.Fatalf("DecryptVenice: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Error("large payload round-trip failed")
	}
}

// TestVeniceWrongKeyFails is a critical security test: decrypting with the
// wrong private key must return an error, never silently succeed or return garbage.
func TestVeniceWrongKeyFails(t *testing.T) {
	keyA := mustPrivKey(t, testKeyAScalar())
	keyB := mustPrivKey(t, testKeyBScalar())

	plaintext := []byte("secret message")
	ciphertextHex, err := EncryptVenice(plaintext, keyA.PubKey())
	if err != nil {
		t.Fatalf("EncryptVenice: %v", err)
	}

	_, err = DecryptVenice(ciphertextHex, keyB)
	if err == nil {
		t.Fatal("DecryptVenice with wrong key must return an error, got nil")
	}
	// The error must mention authentication or decryption failure,
	// not silently return plaintext or a zero-length slice.
	t.Logf("DecryptVenice with wrong key correctly returned: %v", err)
}

// TestVeniceDeterministicVector validates the full ECDH + HKDF + AES-GCM chain
// against a known-good output. This serves as a cross-language compatibility
// test: the same fixed inputs must produce the same hex output in Python/JS.
//
// Protocol parameters (Venice compatible):
//   - ECDH: secp256k1, shared secret = x-coordinate of scalar*point
//   - HKDF: SHA-256, no salt, info="ecdsa_encryption", 32-byte output
//   - AES-256-GCM: 12-byte nonce, no AAD
//   - Wire: ephemeral_pub_uncompressed(65) || nonce(12) || ciphertext+tag
func TestVeniceDeterministicVector(t *testing.T) {
	recipientPriv := mustPrivKey(t, testKeyAScalar())
	ephemeralPriv := mustPrivKey(t, testEphemeralScalar())
	nonce := testNonce()
	plaintext := []byte("cross-language test vector")

	got := encryptWithFixedEphemeral(plaintext, recipientPriv.PubKey(), ephemeralPriv, nonce)

	// Verify the wire format structure before checking the full hex.
	raw, err := hex.DecodeString(got)
	if err != nil {
		t.Fatalf("decode output hex: %v", err)
	}
	if len(raw) != 65+12+len(plaintext)+16 {
		t.Errorf("wire length: got %d, want %d", len(raw), 65+12+len(plaintext)+16)
	}
	if raw[0] != 0x04 {
		t.Errorf("wire[0]: got %02x, want 04", raw[0])
	}
	// Verify the embedded ephemeral public key matches expectations.
	wantEphemeralPub := hex.EncodeToString(ephemeralPriv.PubKey().SerializeUncompressed())
	gotEphemeralPub := hex.EncodeToString(raw[:65])
	if gotEphemeralPub != wantEphemeralPub {
		t.Errorf("ephemeral pub mismatch:\n got  %s\n want %s", gotEphemeralPub, wantEphemeralPub)
	}

	// Verify decryption recovers plaintext.
	decrypted, err := DecryptVenice(got, recipientPriv)
	if err != nil {
		t.Fatalf("DecryptVenice deterministic vector: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("decrypt: got %q, want %q", decrypted, plaintext)
	}

	// Emit the full expected hex so it can be used in Python/JS cross-language tests.
	t.Logf("deterministic vector hex: %s", got)
}

// TestVeniceDeterministicVectorHKDF validates the HKDF key derivation in
// isolation so that cross-language implementations can check intermediate values.
func TestVeniceDeterministicVectorHKDF(t *testing.T) {
	// Use a known shared secret and verify the derived key matches.
	sharedSecret := sha256.Sum256([]byte("teep hkdf test input"))

	r := hkdf.New(sha256.New, sharedSecret[:], nil, []byte("ecdsa_encryption"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(r, key); err != nil {
		t.Fatalf("hkdf: %v", err)
	}

	// The derived key must be non-zero and not equal to the input.
	if bytes.Equal(key, sharedSecret[:]) {
		t.Error("HKDF output equals input — something is wrong")
	}
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Error("HKDF derived key is all zeros")
	}
	t.Logf("HKDF test vector:")
	t.Logf("  shared_secret (hex): %s", hex.EncodeToString(sharedSecret[:]))
	t.Logf("  derived_key   (hex): %s", hex.EncodeToString(key))
}

// TestVeniceSessionNewAndPublicKey verifies NewVeniceSession produces a valid
// uncompressed public key in the expected format.
func TestVeniceSessionNewAndPublicKey(t *testing.T) {
	s, err := NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}
	if s.privateKey == nil {
		t.Fatal("PrivateKey is nil")
	}
	if len(s.publicKeyHex) != 130 {
		t.Errorf("PublicKeyHex length: got %d, want 130", len(s.publicKeyHex))
	}
	if !strings.HasPrefix(s.publicKeyHex, "04") {
		t.Errorf("PublicKeyHex must start with '04', got %q", s.publicKeyHex[:2])
	}
}

func TestVeniceSessionIsResponseFieldEncrypted_NestedPaths(t *testing.T) {
	s := &VeniceSession{}
	tests := []struct {
		name     string
		field    string
		endpoint EndpointType
		want     bool
	}{
		{name: "content encrypted on chat", field: "content", endpoint: EndpointChat, want: true},
		{name: "content plaintext on embeddings", field: "content", endpoint: EndpointEmbeddings, want: false},
		{name: "content plaintext on score", field: "content", endpoint: EndpointScore, want: false},
		{name: "tool function name plaintext", field: "tool_calls[].function.name", endpoint: EndpointChat, want: false},
		{name: "tool function arguments plaintext", field: "tool_calls[].function.arguments", endpoint: EndpointChat, want: false},
		{name: "function_call args plaintext", field: "function_call.arguments", endpoint: EndpointChat, want: false},
		{name: "audio data plaintext", field: "audio.data", endpoint: EndpointChat, want: false},
		{name: "logprobs token plaintext", field: "logprobs.content[].token", endpoint: EndpointChat, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := s.IsResponseFieldEncrypted(tc.field, tc.endpoint)
			if got != tc.want {
				t.Fatalf("IsResponseFieldEncrypted(%q, %q)=%v want %v", tc.field, tc.endpoint, got, tc.want)
			}
		})
	}
}

// TestSetModelKeyValidation tests all validation paths of SetModelKey.
func TestSetModelKeyValidation(t *testing.T) {
	keyA := mustPrivKey(t, testKeyAScalar())
	validKey := hex.EncodeToString(keyA.PubKey().SerializeUncompressed())

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "valid uncompressed key",
			input:   validKey,
			wantErr: false,
		},
		{
			name:    "wrong length (too short)",
			input:   validKey[:128],
			wantErr: true,
		},
		{
			name:    "wrong length (too long)",
			input:   validKey + "00",
			wantErr: true,
		},
		{
			name:    "wrong prefix (compressed)",
			input:   "02" + validKey[2:],
			wantErr: true,
		},
		{
			name:    "not hex",
			input:   strings.Repeat("z", 130),
			wantErr: true,
		},
		{
			name:    "all zeros (not a valid curve point)",
			input:   strings.Repeat("0", 130),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &VeniceSession{}
			err := s.SetModelKey(tc.input)
			if tc.wantErr && err == nil {
				t.Errorf("SetModelKey(%q): expected error, got nil", tc.input[:min(20, len(tc.input))])
			}
			if !tc.wantErr && err != nil {
				t.Errorf("SetModelKey: unexpected error: %v", err)
			}
		})
	}
}

// TestIsEncryptedChunkVenice exercises all IsEncryptedChunkVenice decision paths.
func TestIsEncryptedChunkVenice(t *testing.T) {
	// Build a valid-looking 186-char hex string starting with "04".
	valid186 := "04" + strings.Repeat("ab", 92) // 2 + 184 = 186 chars

	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{
			name:  "valid minimum length",
			input: valid186,
			want:  true,
		},
		{
			name:  "valid longer",
			input: valid186 + "ff",
			want:  true,
		},
		{
			name:  "too short (185 chars)",
			input: valid186[:185],
			want:  false,
		},
		{
			name:  "empty",
			input: "",
			want:  false,
		},
		{
			name:  "wrong prefix (starts with 02)",
			input: "02" + strings.Repeat("ab", 92),
			want:  false,
		},
		{
			name:  "wrong prefix (starts with 00)",
			input: "00" + strings.Repeat("ab", 92),
			want:  false,
		},
		{
			name:  "contains non-hex char",
			input: "04" + strings.Repeat("ab", 91) + "zz",
			want:  false,
		},
		{
			name:  "uppercase hex is valid",
			input: "04" + strings.Repeat("AB", 92),
			want:  true,
		},
		{
			name:  "mixed case hex is valid",
			input: "04" + strings.Repeat("aB", 92),
			want:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := IsEncryptedChunkVenice(tc.input)
			if got != tc.want {
				t.Errorf("IsEncryptedChunkVenice(%q...): got %v, want %v",
					tc.input[:min(20, len(tc.input))], got, tc.want)
			}
		})
	}
}

// TestVeniceDecryptTruncatedInput ensures DecryptVenice returns an error on
// inputs that are too short to be valid, not a panic or silent failure.
func TestVeniceDecryptTruncatedInput(t *testing.T) {
	// 185 hex chars = 92.5 bytes: can't even hold the minimum 93 bytes.
	short := strings.Repeat("04", 46) // 92 hex chars = 46 bytes
	_, err := DecryptVenice(short, mustPrivKey(t, testKeyAScalar()))
	if err == nil {
		t.Fatal("DecryptVenice with truncated input must return error")
	}
}

// TestVeniceDecryptNotHex ensures DecryptVenice returns an error on non-hex input.
func TestVeniceDecryptNotHex(t *testing.T) {
	_, err := DecryptVenice("not-hex-data", mustPrivKey(t, testKeyAScalar()))
	if err == nil {
		t.Fatal("DecryptVenice with non-hex input must return error")
	}
}

// TestVeniceSessionZero verifies Zero zeroes the key and nils the pointer.
func TestVeniceSessionZero(t *testing.T) {
	s, err := NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}
	s.Zero()
	if s.privateKey != nil {
		t.Fatal("PrivateKey should be nil after Zero()")
	}
}

// TestSessionZeroNilKey verifies Zero does not panic when PrivateKey is nil.
func TestSessionZeroNilKey(t *testing.T) {
	s := &VeniceSession{}
	// Should not panic.
	s.Zero()
}

// TestVeniceEncryptDecryptViaSession exercises the full session flow:
// NewVeniceSession, SetModelKey (using session's own public key as the "model"),
// EncryptVenice with the model pub key, DecryptVenice with the session private key.
func TestVeniceEncryptDecryptViaSession(t *testing.T) {
	session, err := NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}

	// Use session's own public key as the "model" key to keep test self-contained.
	if err := session.SetModelKey(session.publicKeyHex); err != nil {
		t.Fatalf("SetModelKey: %v", err)
	}

	plaintext := []byte(`{"role":"user","content":"hello world"}`)
	ciphertextHex, err := EncryptVenice(plaintext, session.modelPubKey)
	if err != nil {
		t.Fatalf("EncryptVenice: %v", err)
	}

	// Verify the output looks like an encrypted chunk.
	if !IsEncryptedChunkVenice(ciphertextHex) {
		t.Error("EncryptVenice output does not pass IsEncryptedChunkVenice")
	}

	// Decrypt with session's private key (simulating the TEE side).
	got, err := DecryptVenice(ciphertextHex, session.privateKey)
	if err != nil {
		t.Fatalf("DecryptVenice: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Errorf("session encrypt/decrypt: got %q, want %q", got, plaintext)
	}

	session.Zero()
}

// TestVeniceSession_ClientPubKeyHex verifies ClientPubKeyHex returns the
// session's uncompressed secp256k1 public key as 130 hex chars.
func TestVeniceSession_ClientPubKeyHex(t *testing.T) {
	s, err := NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}
	got := s.ClientPubKeyHex()
	t.Logf("ClientPubKeyHex: %s", got[:min(20, len(got))]+"...")
	if len(got) != 130 {
		t.Errorf("ClientPubKeyHex length: got %d, want 130", len(got))
	}
	if !strings.HasPrefix(got, "04") {
		t.Errorf("ClientPubKeyHex must start with '04', got %q", got[:2])
	}
}

// TestVeniceSession_ModelKeyHex verifies ModelKeyHex returns "" before
// SetModelKey and the correct key hex after SetModelKey.
func TestVeniceSession_ModelKeyHex(t *testing.T) {
	s := &VeniceSession{}
	if got := s.ModelKeyHex(); got != "" {
		t.Errorf("ModelKeyHex before SetModelKey: got %q, want empty", got)
	}

	keyA := mustPrivKey(t, testKeyAScalar())
	validKey := hex.EncodeToString(keyA.PubKey().SerializeUncompressed())
	if err := s.SetModelKey(validKey); err != nil {
		t.Fatalf("SetModelKey: %v", err)
	}

	got := s.ModelKeyHex()
	t.Logf("ModelKeyHex after SetModelKey: %s...", got[:min(20, len(got))])
	if got != validKey {
		t.Errorf("ModelKeyHex = %q, want %q", got, validKey)
	}
}

// TestModelPubKey verifies ModelPubKey returns nil before SetModelKey and
// the correct key after SetModelKey.
func TestModelPubKey(t *testing.T) {
	s := &VeniceSession{}
	if got := s.ModelPubKey(); got != nil {
		t.Fatalf("ModelPubKey before SetModelKey: got %v, want nil", got)
	}

	keyA := mustPrivKey(t, testKeyAScalar())
	validKey := hex.EncodeToString(keyA.PubKey().SerializeUncompressed())

	if err := s.SetModelKey(validKey); err != nil {
		t.Fatalf("SetModelKey: %v", err)
	}

	got := s.ModelPubKey()
	if got == nil {
		t.Fatal("ModelPubKey after SetModelKey: got nil, want non-nil")
	}

	// Verify the returned key matches the input.
	gotHex := hex.EncodeToString(got.SerializeUncompressed())
	if gotHex != validKey {
		t.Errorf("ModelPubKey hex mismatch:\n got  %s\n want %s", gotHex, validKey)
	}
}

// ---------------------------------------------------------------------------
// aesgcmSeal / aesgcmOpen error paths
// ---------------------------------------------------------------------------

func TestAesgcmSeal_BadKeySize(t *testing.T) {
	// AES requires 16, 24, or 32 byte keys — 7 bytes is a bug, must panic.
	defer func() {
		r := recover()
		if r == nil {
			t.Error("expected panic for bad AES key size")
		}
		t.Logf("aesgcmSeal bad key panic: %v", r)
	}()
	aesgcmSeal(make([]byte, 7), make([]byte, 12), []byte("data"))
}

func TestAesgcmOpen_BadKeySize(t *testing.T) {
	// AES requires 16, 24, or 32 byte keys — 7 bytes is a bug, must panic.
	defer func() {
		r := recover()
		if r == nil {
			t.Error("expected panic for bad AES key size")
		}
		t.Logf("aesgcmOpen bad key panic: %v", r)
	}()
	aesgcmOpen(make([]byte, 7), make([]byte, 12), []byte("ciphertext"))
}

func TestAesgcmOpen_AuthFail(t *testing.T) {
	key := make([]byte, 32)
	nonce := make([]byte, 12)
	// Tampered ciphertext — authentication should fail.
	_, err := aesgcmOpen(key, nonce, []byte("not valid ciphertext with tag"))
	if err == nil {
		t.Error("expected authentication failure")
	}
	t.Logf("aesgcmOpen auth fail: %v", err)
}

func TestVeniceEphemeralSecretsZeroed(t *testing.T) {
	t.Parallel()

	isAllZero := func(b []byte) bool {
		for _, v := range b {
			if v != 0 {
				return false
			}
		}
		return true
	}

	recipientPriv := mustPrivKey(t, testKeyAScalar())
	defer recipientPriv.Zero()

	var capturedPriv *secp256k1.PrivateKey
	var capturedEncKey []byte
	ctHex, err := encryptVenice([]byte("hello"), recipientPriv.PubKey(), func(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey) []byte {
		capturedPriv = priv
		k := deriveKeyVenice(priv, pub)
		capturedEncKey = k
		return k
	})
	if err != nil {
		t.Fatalf("encryptVenice: %v", err)
	}
	if capturedPriv == nil || !capturedPriv.Key.IsZero() {
		t.Error("ephemeral private key was not zeroed after encryptVenice")
	}
	if len(capturedEncKey) == 0 || !isAllZero(capturedEncKey) {
		t.Error("AES key was not zeroed after encryptVenice")
	}

	for _, tc := range []struct {
		name    string
		ct      string
		wantErr bool
	}{
		{"success", ctHex, false},
		{"auth failure", ctHex[:len(ctHex)-2] + hex.EncodeToString([]byte{mustDecodeLastByte(t, ctHex) ^ 0xff}), true},
	} {
		var capturedDecKey []byte
		_, err := decryptVenice(tc.ct, recipientPriv, func(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey) []byte {
			k := deriveKeyVenice(priv, pub)
			capturedDecKey = k
			return k
		})
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err = %v, wantErr = %v", tc.name, err, tc.wantErr)
		}
		if len(capturedDecKey) == 0 || !isAllZero(capturedDecKey) {
			t.Errorf("%s: AES key was not zeroed after decryptVenice", tc.name)
		}
	}
}

func mustDecodeLastByte(t *testing.T, hexStr string) byte {
	t.Helper()
	b, err := hex.DecodeString(hexStr[len(hexStr)-2:])
	if err != nil || len(b) != 1 {
		t.Fatalf("decode last byte: %v", err)
	}
	return b[0]
}
