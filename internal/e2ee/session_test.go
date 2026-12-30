package e2ee

import (
	"bytes"
	"crypto/subtle"
	"testing"
)

type trackingDecryptor struct {
	zeroed bool
}

func (d *trackingDecryptor) IsEncryptedChunk(string) bool                       { return false }
func (d *trackingDecryptor) Decrypt(string) ([]byte, error)                     { return nil, nil }
func (d *trackingDecryptor) IsResponseFieldEncrypted(string, EndpointType) bool { return false }
func (d *trackingDecryptor) Zero()                                              { d.zeroed = true }

func isAllZero(b []byte) bool {
	return subtle.ConstantTimeCompare(b, make([]byte, len(b))) == 1
}

func TestEncryptResultZero(t *testing.T) {
	// Nil receiver and zero value must not panic.
	var nilRes *EncryptResult
	nilRes.Zero()
	(&EncryptResult{}).Zero()

	nearSecret := bytes.Repeat([]byte{0xAA}, 32)
	near := &NearV4{secret: nearSecret}
	dec := &trackingDecryptor{}
	chutesCT := bytes.Repeat([]byte{0xBB}, 16)
	chutes := &ChutesE2EE{Session: &ChutesSession{RequestCiphertext: chutesCT}}
	ehbpKey := bytes.Repeat([]byte{0xCC}, 32)
	ehbp := &EHBPSession{encapKey: ehbpKey}

	res := &EncryptResult{
		NearV4:  near,
		Session: dec,
		Chutes:  chutes,
		EHBP:    ehbp,
	}
	res.Zero()

	if near.secret != nil || !isAllZero(nearSecret) {
		t.Fatal("NearV4 secret was not zeroed and cleared")
	}
	if !dec.zeroed {
		t.Fatal("Session.Zero was not called")
	}
	if chutes.Session.RequestCiphertext != nil || !isAllZero(chutesCT) {
		t.Fatal("ChutesSession ciphertext was not zeroed and cleared")
	}
	if ehbp.encapKey != nil || !isAllZero(ehbpKey) {
		t.Fatal("EHBPSession encapKey was not zeroed and cleared")
	}
}
