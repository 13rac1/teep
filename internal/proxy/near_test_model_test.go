package proxy

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"net/http"
	"testing"

	"github.com/13rac1/teep/internal/e2ee"
)

// nearTestModel is the key of a NEAR model backend in a test.
type nearTestModel struct {
	pubHex string
	priv   *ecdh.PrivateKey
}

// newNearTestModel returns a model backend with a new Ed25519 key.
func newNearTestModel(t *testing.T) *nearTestModel {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := sha512.Sum512(priv.Seed())
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	x25519Priv, err := ecdh.X25519().NewPrivateKey(h[:32])
	if err != nil {
		t.Fatal(err)
	}
	return &nearTestModel{pubHex: hex.EncodeToString(pub), priv: x25519Priv}
}

// openRequestField decrypts one E2EE v3 request field as the model backend
// does: with the reply key that arrived in the X-Client-Pub-Key header of r.
func (m *nearTestModel) openRequestField(r *http.Request, ciphertextHex, label string) ([]byte, error) {
	replyPub, err := hex.DecodeString(r.Header.Get("X-Client-Pub-Key"))
	if err != nil || len(replyPub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid reply key")
	}
	return e2ee.DecryptXChaCha20WithAAD(ciphertextHex, m.priv, e2ee.NearRequestAAD(replyPub, label))
}
