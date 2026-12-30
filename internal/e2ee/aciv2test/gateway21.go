package aciv2test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/crypto/curve25519"
)

const suite21 = "x25519-aes-256-gcm-hkdf-sha256-v2.1"

type request21 struct{ xclient, secret []byte }

// NewV21 adds a separate X25519 service key to the gateway.
func NewV21(tb testing.TB) *Gateway {
	tb.Helper()
	g := New(tb)
	g.xkey = make([]byte, 32)
	tb.Cleanup(func() { clear(g.xkey) })
	if _, err := rand.Read(g.xkey); err != nil {
		tb.Fatal(err)
	}
	return g
}

// X25519KeyHex returns the gateway public key for the v2.1 suite.
func (g *Gateway) X25519KeyHex() string {
	pub, err := curve25519.X25519(g.xkey, curve25519.Basepoint)
	if err != nil {
		g.t.Fatal(err)
	}
	return hex.EncodeToString(pub)
}

// Zero clears the request secret after a v2.1 exchange.
func (r *Request) Zero() {
	if r.request21 != nil {
		clear(r.secret)
	}
}

// ResponseHeaders sets the v2.1 encryption indicators.
func (r *Request) ResponseHeaders(h http.Header) {
	if r.request21 == nil {
		return
	}
	h.Set("X-E2ee-Applied", "true")
	h.Set("X-E2ee-Version", "2.1")
	h.Set("X-E2ee-Algo", suite21)
}

func serviceAEAD(private, public, salt []byte, info string) (cipher.AEAD, error) {
	shared, err := curve25519.X25519(private, public)
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	k, err := hkdf.Key(sha256.New, shared, salt, info, 32)
	if err != nil {
		return nil, err
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (r *Request) fieldAAD(field string, id *string) []byte {
	m := map[string]any{"algo": suite21, "model": r.Model, "nonce": r.Nonce, "ts": r.Timestamp}
	switch {
	case field == "":
		m["purpose"] = "aci.e2ee.request-key.v2.1"
		m["client_pub_key"] = hex.EncodeToString(r.xclient)
	case id == nil:
		m["purpose"] = "aci.e2ee.request.v2.1"
		m["field"] = field
	default:
		m["purpose"] = "aci.e2ee.response.v2.1"
		m["field"] = field
		m["id"] = *id
	}
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	c, err := jsoncanonicalizer.Transform(b)
	if err != nil {
		panic(err)
	}
	return c
}

func (g *Gateway) open21(r *Request, field, encoded string) ([]byte, error) {
	b, err := hex.DecodeString(encoded)
	if err != nil || len(b) < 60 {
		return nil, errors.New("invalid gateway ciphertext")
	}
	label := "aci.e2ee.v2.1.x25519"
	if field == "" {
		label += ".request-key"
	}
	a, err := serviceAEAD(g.xkey, b[:32], r.secret, label)
	if err != nil {
		return nil, err
	}
	return a.Open(nil, b[32:44], b[44:], r.fieldAAD(field, nil))
}

func (g *Gateway) read21(r *Request, h http.Header, body []byte) {
	g.t.Helper()
	if subtle.ConstantTimeCompare([]byte(g.X25519KeyHex()), []byte(r.ModelKey)) != 1 || len(r.xclient) != 32 || len(h.Values("X-E2ee-Request-Key")) != 1 {
		g.t.Fatal("invalid v2.1 request headers")
	}
	opened, err := g.open21(r, "", h.Get("X-E2ee-Request-Key"))
	if err != nil || len(opened) != 64 {
		g.t.Fatal("invalid sealed request key")
	}
	defer clear(opened)
	canonical, err := jsoncanonicalizer.Transform(body)
	if err != nil {
		g.t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if subtle.ConstantTimeCompare(digest[:], opened[32:]) != 1 {
		g.t.Fatal("invalid request body digest")
	}
	r.secret = append([]byte(nil), opened[:32]...)
}

func (g *Gateway) encrypt21(r *Request, id, field, text string) string {
	g.t.Helper()
	var priv [32]byte
	defer clear(priv[:])
	if _, err := rand.Read(priv[:]); err != nil {
		g.t.Fatal(err)
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		g.t.Fatal(err)
	}
	a, err := serviceAEAD(priv[:], r.xclient, r.secret, "aci.e2ee.v2.1.x25519")
	if err != nil {
		g.t.Fatal(err)
	}
	nonce := make([]byte, a.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		g.t.Fatal(err)
	}
	return hex.EncodeToString(a.Seal(append(pub, nonce...), nonce, []byte(text), r.fieldAAD(field, &id)))
}

// SignEvent authenticates the encrypted event before SSE framing.
func (g *Gateway) SignEvent(r Request, event map[string]any) {
	if r.request21 == nil {
		return
	}
	key, err := hkdf.Key(sha256.New, r.secret, nil, "aci.e2ee.v2.1.response-mac", 32)
	if err != nil {
		g.t.Fatal(err)
	}
	defer clear(key)
	b, err := json.Marshal(event)
	if err != nil {
		g.t.Fatal(err)
	}
	canonical, err := jsoncanonicalizer.Transform(b)
	if err != nil {
		g.t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(canonical)
	event["e2ee_mac"] = hex.EncodeToString(mac.Sum(nil))
}
