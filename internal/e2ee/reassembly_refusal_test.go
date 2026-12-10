package e2ee

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReassembleNonStreamRefusesBadStream checks that reassembly fails, and
// returns no body, for a stream without a chunk, a tool call delta of the
// wrong shape, and a last chunk that has no usable response metadata.
func TestReassembleNonStreamRefusesBadStream(t *testing.T) {
	session := testVeniceSession(t)
	defer session.Zero()
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"stream has only the end marker", "data: [DONE]\n\n", "no SSE chunks received"},
		{"tool call delta has no index", "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"f\"}}]}}]}\n\ndata: [DONE]\n\n", "missing required index field"},
		{"tool call delta index is a string", "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":\"a\"}]}}]}\n\ndata: [DONE]\n\n", "parse tool_call delta"},
		{"tool calls is an object", "data: {\"choices\":[{\"delta\":{\"tool_calls\":{}}}]}\n\ndata: [DONE]\n\n", "parse decrypted tool calls"},
		{"last chunk id is a number", "data: {\"id\":5}\n\ndata: [DONE]\n\n", "parse metadata from last chunk"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, err := ReassembleNonStream(strings.NewReader(tc.body), session, EndpointChat)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if out != nil {
				t.Fatalf("returned %d bytes with an error", len(out))
			}
		})
	}
}

// TestRelayNonStreamRefusesOversizedBody checks that the relay answers 502,
// returns ErrRelayFailed and writes no upstream bytes for a response body
// over MaxNonStreamResponseBytes.
func TestRelayNonStreamRefusesOversizedBody(t *testing.T) {
	body := strings.NewReader(strings.Repeat("x", MaxNonStreamResponseBytes+1))
	rec := httptest.NewRecorder()
	_, err := RelayNonStreamForEndpoint(context.Background(), rec, body, nil, EndpointChat)
	if !errors.Is(err, ErrRelayFailed) || !strings.Contains(err.Error(), "exceeds 10 MiB") {
		t.Fatalf("err = %v, want ErrRelayFailed about the size", err)
	}
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "xxxx") {
		t.Fatalf("status = %d, body %d bytes; want 502 without the upstream bytes", rec.Code, rec.Body.Len())
	}
}

// TestRelayNonStreamAcceptsBodyAtLimit checks the boundary: a body of exactly
// MaxNonStreamResponseBytes passes through when there is no session.
func TestRelayNonStreamAcceptsBodyAtLimit(t *testing.T) {
	body := strings.NewReader(strings.Repeat("x", MaxNonStreamResponseBytes))
	rec := httptest.NewRecorder()
	if _, err := RelayNonStreamForEndpoint(context.Background(), rec, body, nil, EndpointChat); err != nil {
		t.Fatalf("err = %v", err)
	}
	if rec.Code != http.StatusOK || rec.Body.Len() != MaxNonStreamResponseBytes {
		t.Fatalf("status = %d, body %d bytes; want 200 and %d bytes", rec.Code, rec.Body.Len(), MaxNonStreamResponseBytes)
	}
}

// TestZeroSessionsClearsEveryOwnedSession checks that ZeroSessions clears the
// field-level session, the Chutes session and the EHBP session, and accepts
// nil arguments.
func TestZeroSessionsClearsEveryOwnedSession(t *testing.T) {
	ZeroSessions(nil, nil, nil)
	ZeroSessions(nil, &ChutesE2EE{}, nil)

	venice := testVeniceSession(t)
	chutes, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	ehbp, err := NewEHBPSession(generateX25519KeyPair(t).PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	chutes.RequestCiphertext = bytes.Repeat([]byte{0xAA}, 32)

	// Keep the slice headers and the key pointer: the pointer checks below
	// prove the references are dropped, the kept headers prove the bytes are
	// overwritten.
	veniceKey := venice.privateKey
	ciphertext := chutes.RequestCiphertext
	encapKey := ehbp.encapKey
	if veniceKey == nil || veniceKey.Key.IsZero() {
		t.Fatal("Venice private key is not set before ZeroSessions")
	}
	if len(encapKey) == 0 || allZero(encapKey) {
		t.Fatal("EHBP encapsulated key is empty or zero before ZeroSessions")
	}

	ZeroSessions(venice, &ChutesE2EE{Session: chutes}, ehbp)
	if venice.privateKey != nil || !veniceKey.Key.IsZero() {
		t.Error("Venice private key not cleared")
	}
	if chutes.mlkemDecapKey != nil || chutes.mlkemEncapKey != nil || chutes.RequestCiphertext != nil {
		t.Error("Chutes key references not cleared")
	}
	if !allZero(ciphertext) {
		t.Error("Chutes request ciphertext bytes not overwritten")
	}
	if ehbp.encapKey != nil || ehbp.senderCtx != nil {
		t.Error("EHBP state not cleared")
	}
	if !allZero(encapKey) {
		t.Error("EHBP encapsulated key bytes not overwritten")
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// TestVeniceSetModelKeyRefusesBadHexAndPoint checks the refusals for a key
// that has the right length and prefix but is not hex, or not a curve point.
func TestVeniceSetModelKeyRefusesBadHexAndPoint(t *testing.T) {
	for _, tc := range []struct{ name, key, want string }{
		{"not hex", "04" + strings.Repeat("zz", 64), "not valid hex"},
		{"not a curve point", "04" + strings.Repeat("00", 64), "not a valid secp256k1 point"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &VeniceSession{}
			err := s.SetModelKey(tc.key)
			if err == nil || !strings.Contains(err.Error(), tc.want) || s.modelPubKey != nil {
				t.Fatalf("err = %v, key set = %v; want error containing %q and no key", err, s.modelPubKey != nil, tc.want)
			}
		})
	}
}
