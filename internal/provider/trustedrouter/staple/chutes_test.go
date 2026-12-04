package staple

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
)

func TestChutesSignedBodyAndQuoteBindings(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Minute)}
	certDER, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	s := chutesStaple{Instance: "selected", Key: base64.StdEncoding.EncodeToString(make([]byte, 1184))}
	var nonce attestation.Nonce
	if _, err = rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	s.Nonce = hex.EncodeToString(nonce[:])
	s.Evidence.Cert = certDER
	signed := signedEvidence{Nonce: s.Nonce}
	signed.Evidence.Quote = []byte{1}
	s.Evidence.Body = marshal(t, signed)
	h := sha256.Sum256(s.Evidence.Body)
	s.Evidence.Signature, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	_, cert, n, err := s.open(now)
	if err != nil {
		t.Fatal(err)
	}
	var rd [64]byte
	first := sha256.Sum256([]byte(s.Nonce + s.Key))
	second := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	copy(rd[:32], first[:])
	copy(rd[32:], second[:])
	if err := s.bindKeys(rd, cert, n); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, 32} {
		changed := rd
		changed[offset] ^= 1
		if err := s.bindKeys(changed, cert, n); err == nil {
			t.Errorf("accepted altered quote binding at %d", offset)
		}
	}
	if _, _, _, err := s.open(now.Add(time.Hour)); err == nil {
		t.Error("accepted expired signing certificate")
	}
	other := s
	other.Evidence.Instance = "different"
	if _, _, _, err := other.open(now); err == nil {
		t.Error("accepted conflicting instance IDs")
	}
	other = s
	other.Nonce = hex.EncodeToString(make([]byte, 32))
	if _, _, _, err := other.open(now); err == nil {
		t.Error("accepted challenge different from signed body")
	}
	s.Evidence.Body = append(s.Evidence.Body, ' ')
	if _, _, _, err := s.open(now); err == nil {
		t.Error("accepted modified signed evidence bytes")
	}
}
