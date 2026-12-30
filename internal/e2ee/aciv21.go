package e2ee

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/crypto/curve25519"
)

const (
	// ACIv21Algo identifies the X25519 suite in an authenticated ACI keyset.
	ACIv21Algo     = "x25519-aes-256-gcm-hkdf-sha256-v2.1"
	v21FieldInfo   = "aci.e2ee.v2.1.x25519"
	v21RequestInfo = "aci.e2ee.v2.1.x25519.request-key"
	v21MACInfo     = "aci.e2ee.v2.1.response-mac"
)

// Keep the v2.1 keys separate from the v2 secp256k1 keys. Once selected,
// this suite remains selected even after Zero clears the keys.
type aciV21Keys struct {
	private, service, secret []byte
	sealed                   string
	stream                   bool
	choiceIndex              *uint64
	tools                    map[uint64]v21ToolIdentity
	toolBytes                int
}

// NewACIv21Session creates fresh client keys and a request secret for one
// request to the X25519 key in the verified workload keyset (§10.3).
func NewACIv21Session(modelKeyHex, model string, now time.Time) (*ACIv2Session, error) {
	if model == "" {
		return nil, errors.New("E2EE v2.1 requires the request model")
	}
	service, err := hex.DecodeString(modelKeyHex)
	if err != nil || len(service) != 32 {
		return nil, errors.New("invalid E2EE v2.1 service key")
	}
	keys := &aciV21Keys{private: make([]byte, 32), service: service, secret: make([]byte, 32)}
	s := &ACIv2Session{v21: keys, model: model, modelKeyHex: modelKeyHex, timestamp: now.Unix()}
	nonce := make([]byte, aciv2RequestNonceSize)
	for _, b := range [][]byte{nonce, keys.private, keys.secret} {
		if _, err := io.ReadFull(rand.Reader, b); err != nil {
			s.Zero()
			return nil, fmt.Errorf("generate E2EE v2.1 request material: %w", err)
		}
	}
	pub, err := curve25519.X25519(keys.private, curve25519.Basepoint)
	if err != nil {
		s.Zero()
		return nil, errors.New("E2EE v2.1 client key generation failed")
	}
	s.nonceHex = hex.EncodeToString(nonce)
	s.publicKeyHex = hex.EncodeToString(pub)
	return s, nil
}

// IsV21 identifies sessions that require the request key and response MAC.
func (s *ACIv2Session) IsV21() bool { return s.v21 != nil }

func (s *ACIv2Session) encryptV21Field(field string, plaintext []byte) (string, error) {
	if len(s.v21.secret) != 32 || s.v21.sealed != "" {
		return "", errors.New("E2EE v2.1 request is closed")
	}
	aad, err := s.v21AAD(field, nil)
	if err != nil {
		return "", err
	}
	return sealV21(rand.Reader, s.v21.service, s.v21.secret, v21FieldInfo, plaintext, aad)
}

func (s *ACIv2Session) v21AAD(field string, id *string) ([]byte, error) {
	purpose := "aci.e2ee.request.v2.1"
	if id != nil {
		purpose = "aci.e2ee.response.v2.1"
	}
	return aciv2AAD(&aciv2AADInput{
		purpose: purpose, algo: ACIv21Algo, model: s.model, field: field,
		nonce: s.nonceHex, ts: s.timestamp, responseID: id,
	})
}

// SealRequest binds the response key and the final encrypted body, including
// the stream setting and any session pins. It must run after field encryption.
func (s *ACIv2Session) SealRequest(body []byte) error {
	return s.sealRequest(body, rand.Reader)
}

// SealValidatedRequest binds the response key and an encrypted body whose
// JSON syntax, safe integers, Unicode escapes, model, and stream flag were
// already validated by the caller (internal/provider/aci).
func (s *ACIv2Session) SealValidatedRequest(body []byte, stream bool) error {
	return s.sealValidatedRequest(body, stream, rand.Reader)
}

func (s *ACIv2Session) sealRequest(body []byte, r io.Reader) error {
	if err := ValidateACIJSON(body); err != nil {
		return err
	}
	var full map[string]json.RawMessage
	var model string
	if json.Unmarshal(body, &full) != nil || json.Unmarshal(full["model"], &model) != nil || model != s.model {
		return errors.New("E2EE v2.1 request model mismatch")
	}
	var stream bool
	if raw, ok := full["stream"]; ok && (IsJSONNull(raw) || json.Unmarshal(raw, &stream) != nil) {
		return errors.New("invalid E2EE v2.1 stream flag")
	}
	return s.sealValidatedRequest(body, stream, r)
}

func (s *ACIv2Session) sealValidatedRequest(body []byte, stream bool, r io.Reader) error {
	if !s.IsV21() || len(s.v21.secret) != 32 || s.v21.sealed != "" {
		return errors.New("E2EE v2.1 request cannot be sealed")
	}
	s.v21.stream = stream
	canonical, err := jsoncanonicalizer.Transform(body)
	if err != nil {
		return errors.New("cannot canonicalize E2EE v2.1 request")
	}
	digest := sha256.Sum256(canonical)
	var payload [64]byte
	defer clear(payload[:])
	copy(payload[:32], s.v21.secret)
	copy(payload[32:], digest[:])
	raw, err := json.Marshal(map[string]any{
		"purpose": "aci.e2ee.request-key.v2.1", "algo": ACIv21Algo, "model": s.model,
		"client_pub_key": s.publicKeyHex, "nonce": s.nonceHex, "ts": s.timestamp,
	})
	if err != nil {
		return errors.New("cannot encode E2EE v2.1 request key context")
	}
	aad, err := jsoncanonicalizer.Transform(raw)
	if err != nil {
		return errors.New("cannot canonicalize E2EE v2.1 request key context")
	}
	s.v21.sealed, err = sealV21(r, s.v21.service, nil, v21RequestInfo, payload[:], aad)
	return err
}

func deriveV21Key(private, peer, salt []byte, info string) ([]byte, error) {
	shared, err := curve25519.X25519(private, peer)
	if err != nil {
		return nil, errors.New("invalid E2EE v2.1 key agreement")
	}
	defer clear(shared)
	return hkdf.Key(sha256.New, shared, salt, info, 32)
}

// Each field and the sealed request key use independent ephemeral keys and
// nonces. Their distinct HKDF inputs are defined in §10.4.
func sealV21(r io.Reader, peer, salt []byte, info string, plaintext, aad []byte) (string, error) {
	var ephemeral [32]byte
	defer clear(ephemeral[:])
	if _, err := io.ReadFull(r, ephemeral[:]); err != nil {
		return "", fmt.Errorf("generate E2EE v2.1 ephemeral key: %w", err)
	}
	key, err := deriveV21Key(ephemeral[:], peer, salt, info)
	if err != nil {
		return "", err
	}
	defer clear(key)
	pub, err := curve25519.X25519(ephemeral[:], curve25519.Basepoint)
	if err != nil {
		return "", errors.New("invalid E2EE v2.1 ephemeral key")
	}
	var nonce [12]byte
	if _, err := io.ReadFull(r, nonce[:]); err != nil {
		return "", fmt.Errorf("generate E2EE v2.1 nonce: %w", err)
	}
	wire := make([]byte, 0, 32+12+len(plaintext)+16)
	wire = append(wire, pub...)
	wire = append(wire, nonce[:]...)
	wire = append(wire, aesgcmSealAAD(key, nonce[:], plaintext, aad)...)
	return hex.EncodeToString(wire), nil
}

func validV21Ciphertext(value string) bool {
	if len(value) < 2*(32+12+16) || len(value)%2 != 0 {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if b < '0' || (b > '9' && b < 'a') || b > 'f' {
			return false
		}
	}
	return true
}

func (s *ACIv2Session) openV21(ciphertext, field, id string) ([]byte, error) {
	if !validV21Ciphertext(ciphertext) {
		return nil, errors.New("invalid E2EE v2.1 ciphertext")
	}
	raw, err := hex.DecodeString(ciphertext)
	if err != nil {
		return nil, errors.New("invalid E2EE v2.1 ciphertext encoding")
	}
	key, err := deriveV21Key(s.v21.private, raw[:32], s.v21.secret, v21FieldInfo)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aad, err := s.v21AAD(field, &id)
	if err != nil {
		return nil, errors.New("invalid E2EE v2.1 response field context")
	}
	return aesgcmOpenAAD(key, raw[32:44], raw[44:], aad)
}

// CheckResponseHeaders requires one consistent set of v2.1 headers on a
// successful response. Only the MAC and field tags authenticate an object.
func (s *ACIv2Session) CheckResponseHeaders(h http.Header) error {
	if !s.IsV21() {
		return nil
	}
	for key, want := range map[string]string{"X-E2EE-Applied": "true", "X-E2EE-Version": "2.1", "X-E2EE-Algo": ACIv21Algo} {
		if values := h.Values(key); len(values) != 1 || values[0] != want {
			return fmt.Errorf("%w: invalid E2EE v2.1 %s", ErrDecryptionFailed, key)
		}
	}
	contentType, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	want := "application/json"
	if s.v21.stream {
		want = "text/event-stream"
	}
	if s.v21.sealed == "" || len(h.Values("Content-Type")) != 1 || err != nil || contentType != want {
		return fmt.Errorf("%w: E2EE v2.1 response kind mismatch", ErrDecryptionFailed)
	}
	return nil
}
