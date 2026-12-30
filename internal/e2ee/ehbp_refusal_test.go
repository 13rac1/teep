package e2ee

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestEHBPNewSessionRefusesLowOrderKey checks that an all-zero X25519 server
// key, which has no usable shared secret, does not start a session.
func TestEHBPNewSessionRefusesLowOrderKey(t *testing.T) {
	session, err := NewEHBPSession(make([]byte, 32))
	if err == nil || !strings.Contains(err.Error(), "ehbp:") || session != nil {
		t.Fatalf("session = %v, err = %v; want an ehbp error and no session", session, err)
	}
}

// TestEHBPRequestReaderRefusesFailingBody checks that a read error of the
// plaintext body fails the request stream with that error, and that the
// stream then ends instead of producing more bytes.
func TestEHBPRequestReaderRefusesFailingBody(t *testing.T) {
	priv := generateX25519KeyPair(t)
	session, err := NewEHBPSession(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()

	r := session.EncryptRequest(&failReader{})
	buf := make([]byte, 64)
	n, err := r.Read(buf)
	if n != 0 || err == nil || !strings.Contains(err.Error(), "ehbp: read request body: read failed") {
		t.Fatalf("n = %d, err = %v; want the body read error", n, err)
	}
	n, err = r.Read(buf)
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read after failure: n = %d, err = %v; want io.EOF", n, err)
	}
}

// TestEHBPRequestReaderEndsAfterLastChunk checks that the request stream
// returns io.EOF, with no extra frame, once it sent the last chunk.
func TestEHBPRequestReaderEndsAfterLastChunk(t *testing.T) {
	priv := generateX25519KeyPair(t)
	session, err := NewEHBPSession(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()

	r := session.EncryptRequest(bytes.NewReader([]byte("hello")))
	wire, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if got := serverDecryptRequest(t, priv, session.encapKey, bytes.NewReader(wire)); string(got) != "hello" {
		t.Fatalf("decrypted request = %q, want hello", got)
	}
	if n, err := r.Read(make([]byte, 64)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read after the last chunk: n = %d, err = %v; want io.EOF", n, err)
	}
}

// TestEHBPResponseReaderStopsAfterFailure checks that a response reader that
// failed authentication, or was closed, returns io.EOF and no plaintext.
func TestEHBPResponseReaderStopsAfterFailure(t *testing.T) {
	priv := generateX25519KeyPair(t)
	session, err := NewEHBPSession(priv.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	if _, err := io.ReadAll(session.EncryptRequest(bytes.NewReader([]byte(`{}`)))); err != nil {
		t.Fatal(err)
	}
	enc, nonce := serverEncryptResponse(t, priv, session.encapKey, [][]byte{[]byte("first"), []byte("second")})
	enc[len(enc)-1] ^= 1 // the tag of the second chunk no longer matches

	rc, err := session.DecryptResponse(bytes.NewReader(enc), nonce)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := rc.Read(buf)
	if err != nil || string(buf[:n]) != "first" {
		t.Fatalf("first chunk: %q, %v", buf[:n], err)
	}
	if _, err := rc.Read(buf); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("tampered chunk: err = %v, want ErrDecryptionFailed", err)
	}
	if n, err := rc.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read after failure: n = %d, err = %v; want io.EOF", n, err)
	}
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := rc.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("read after Close: n = %d, err = %v; want io.EOF", n, err)
	}
}
