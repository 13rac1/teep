package e2ee

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// simulateServerStreamInit simulates the server-side of Chutes stream init:
// encapsulates against the client's ML-KEM public key, derives the stream key,
// and returns the KEM ciphertext (base64) + stream key.
func simulateServerStreamInit(t *testing.T, clientSession *ChutesSession) (kemCtB64 string, streamKey []byte) {
	t.Helper()
	sharedSecret, kemCt := clientSession.mlkemEncapKey.Encapsulate()
	streamKey, err := deriveKeyMLKEM(sharedSecret, kemCt, hkdfInfoChutesStream)
	if err != nil {
		t.Fatalf("derive stream key: %v", err)
	}
	kemCtB64 = base64.StdEncoding.EncodeToString(kemCt)
	t.Logf("server stream init: KEM ct size=%d, stream key size=%d", len(kemCt), len(streamKey))
	return kemCtB64, streamKey
}

// simulateServerResponseBlob simulates the server encrypting a non-stream
// response blob: KEM encapsulate + encrypt payload with response key.
func simulateServerResponseBlob(t *testing.T, clientSession *ChutesSession, plaintext []byte) []byte {
	t.Helper()
	sharedSecret, kemCt := clientSession.mlkemEncapKey.Encapsulate()
	respKey, err := deriveKeyMLKEM(sharedSecret, kemCt, hkdfInfoChutesResp)
	if err != nil {
		t.Fatalf("derive response key: %v", err)
	}
	encrypted, err := encryptPayloadChaCha20(plaintext, respKey)
	if err != nil {
		t.Fatalf("encryptPayloadChaCha20: %v", err)
	}
	blob := make([]byte, 0, len(kemCt)+len(encrypted))
	blob = append(blob, kemCt...)
	blob = append(blob, encrypted...)
	t.Logf("server response blob: KEM ct=%d, encrypted=%d, total=%d", len(kemCt), len(encrypted), len(blob))
	return blob
}

// buildChutesSSE builds a complete Chutes E2EE SSE stream with e2e_init + e2e events.
func buildChutesSSE(t *testing.T, kemCtB64 string, streamKey []byte, plainChunks []string) string {
	t.Helper()
	var sb strings.Builder

	// e2e_init event.
	initJSON, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	fmt.Fprintf(&sb, "data: %s\n\n", initJSON)

	// e2e events.
	for _, chunk := range plainChunks {
		encrypted, err := encryptStreamChunkChutes([]byte(chunk), streamKey)
		if err != nil {
			t.Fatalf("encryptStreamChunkChutes: %v", err)
		}
		encB64 := base64.StdEncoding.EncodeToString(encrypted)
		eventJSON, _ := json.Marshal(map[string]string{"e2e": encB64})
		fmt.Fprintf(&sb, "data: %s\n\n", eventJSON)
	}

	sb.WriteString("data: [DONE]\n\n")
	return sb.String()
}

func TestRelayStreamChutes(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	kemCtB64, streamKey := simulateServerStreamInit(t, session)

	// Build OpenAI-format SSE lines that the server would encrypt.
	// The Chutes server encrypts the full SSE line including "data: " prefix
	// and trailing newlines; the relay writes decrypted bytes verbatim.
	chunk1 := "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"}}]}\n\n"
	chunk2 := "data: {\"choices\":[{\"delta\":{\"content\":\" world\"}}]}\n\n"
	sseInput := buildChutesSSE(t, kemCtB64, streamKey, []string{chunk1, chunk2})
	t.Logf("SSE input length: %d bytes", len(sseInput))

	rec := httptest.NewRecorder()
	stats, err := RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(sseInput), session)
	if err != nil {
		t.Fatalf("RelayStreamChutes: %v", err)
	}

	if stats.Chunks != 2 {
		t.Errorf("authenticated chunks = %d, want 2", stats.Chunks)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("Content-Type = %q, want text/event-stream", ct)
	}

	body := rec.Body.String()
	t.Logf("relay output:\n%s", body)

	if !strings.Contains(body, `"content":"Hello"`) {
		t.Error("chunk 1 content not found in relay output")
	}
	if !strings.Contains(body, `"content":" world"`) {
		t.Error("chunk 2 content not found in relay output")
	}
	if !strings.Contains(body, "data: [DONE]") {
		t.Error("[DONE] marker not found")
	}
}

func TestRelayStreamChutes_ZerosStreamKey(t *testing.T) {
	t.Parallel()

	isAllZero := func(b []byte) bool {
		for _, v := range b {
			if v != 0 {
				return false
			}
		}
		return true
	}

	t.Run("zeros replaced key and final key on success", func(t *testing.T) {
		t.Parallel()
		session, err := NewChutesSession()
		if err != nil {
			t.Fatalf("NewChutesSession: %v", err)
		}
		defer session.Zero()

		kem1, _ := simulateServerStreamInit(t, session)
		kem2, key2 := simulateServerStreamInit(t, session)

		init1, _ := json.Marshal(map[string]string{"e2e_init": kem1})
		init2, _ := json.Marshal(map[string]string{"e2e_init": kem2})
		enc, err := encryptStreamChunkChutes([]byte("data: {\"ok\":true}\n\n"), key2)
		if err != nil {
			t.Fatalf("encryptStreamChunkChutes: %v", err)
		}
		e2eEv, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(enc)})
		sseInput := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: %s\n\ndata: [DONE]\n\n", init1, init2, e2eEv)

		var derived [][]byte
		rec := httptest.NewRecorder()
		_, err = relayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(sseInput), session, func(raw json.RawMessage, s *ChutesSession) ([]byte, error) {
			if len(derived) == 1 && !isAllZero(derived[0]) {
				t.Error("first stream key was not zeroed before replacing on second e2e_init")
			}
			k, derr := DecryptChutesInitEvent(raw, s)
			if derr == nil {
				derived = append(derived, k)
			}
			return k, derr
		})
		if err != nil {
			t.Fatalf("relayStreamChutes: %v", err)
		}
		if len(derived) != 2 {
			t.Fatalf("derived %d keys, want 2", len(derived))
		}
		for i, k := range derived {
			if !isAllZero(k) {
				t.Errorf("stream key %d was not zeroed on return", i)
			}
		}
	})

	t.Run("zeros stream key on error return", func(t *testing.T) {
		t.Parallel()
		session, err := NewChutesSession()
		if err != nil {
			t.Fatalf("NewChutesSession: %v", err)
		}
		defer session.Zero()

		kem1, _ := simulateServerStreamInit(t, session)
		init1, _ := json.Marshal(map[string]string{"e2e_init": kem1})
		errEv, _ := json.Marshal(map[string]string{"e2e_error": "boom"})
		sseInput := fmt.Sprintf("data: %s\n\ndata: %s\n\n", init1, errEv)

		var derived []byte
		rec := httptest.NewRecorder()
		_, err = relayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(sseInput), session, func(raw json.RawMessage, s *ChutesSession) ([]byte, error) {
			k, derr := DecryptChutesInitEvent(raw, s)
			derived = k
			return k, derr
		})
		if err == nil {
			t.Fatal("expected error for e2e_error event")
		}
		if len(derived) == 0 {
			t.Fatal("expected stream key to be derived before error")
		}
		if !isAllZero(derived) {
			t.Error("stream key was not zeroed on error return")
		}
	})
}

func TestRelayStreamChutes_MissingInit(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	// Send e2e event without prior e2e_init.
	input := `data: {"e2e":"dGVzdA=="}` + "\n\n"

	rec := httptest.NewRecorder()
	_, err = RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(input), session)
	if err == nil {
		t.Fatal("expected error from RelayStreamChutes")
	}
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("error should wrap ErrDecryptionFailed, got: %v", err)
	}

	// Pre-header decryption errors no longer write HTTP responses,
	// allowing callers to retry with a different instance.
	if rec.Body.Len() != 0 {
		t.Errorf("expected empty body for pre-header error, got: %s", rec.Body.String())
	}
	t.Logf("missing init error: %v", err)
}

func TestRelayStreamChutes_E2EError(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	kemCtB64, _ := simulateServerStreamInit(t, session)

	// e2e_init followed by e2e_error.
	initJSON, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	errJSON, _ := json.Marshal(map[string]string{"e2e_error": "server exploded"})
	input := fmt.Sprintf("data: %s\n\ndata: %s\n\n", initJSON, errJSON)

	rec := httptest.NewRecorder()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	_, err = RelayStreamChutes(context.Background(), log, rec, strings.NewReader(input), session)
	// The e2e_error value is an upstream error message: the log names the
	// length of its raw JSON (17 bytes with the quotes), never its text.
	if strings.Contains(logs.String(), "exploded") {
		t.Errorf("log holds the e2e_error text:\n%s", logs.String())
	}
	if !strings.Contains(logs.String(), "error_bytes=17") {
		t.Errorf("log does not hold error_bytes=17:\n%s", logs.String())
	}
	if err == nil {
		t.Fatal("expected error from RelayStreamChutes")
	}
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("error should wrap ErrDecryptionFailed, got: %v", err)
	}

	// Pre-header: no HTTP response written (caller writes after retries).
	if rec.Body.Len() != 0 {
		t.Errorf("expected empty body for pre-header error, got: %s", rec.Body.String())
	}
	t.Logf("e2e_error: %v", err)
}

func TestRelayNonStreamChutes(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	plainJSON := `{"choices":[{"message":{"role":"assistant","content":"Hi!"}}]}`
	blob := simulateServerResponseBlob(t, session, []byte(plainJSON))

	rec := httptest.NewRecorder()
	_, err = RelayNonStreamChutes(context.Background(), rec, strings.NewReader(string(blob)), session)
	if err != nil {
		t.Fatalf("RelayNonStreamChutes: %v", err)
	}

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}

	body := rec.Body.String()
	t.Logf("decrypted non-stream: %s", body)
	if body != plainJSON {
		t.Errorf("body mismatch:\n  got:  %s\n  want: %s", body, plainJSON)
	}
}

func TestRelayStreamChutes_UnparseableEvent(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	// An unparseable JSON event in the E2EE stream must abort (not continue).
	input := "data: not-valid-json!!!\n\ndata: [DONE]\n\n"

	rec := httptest.NewRecorder()
	stats, err := RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(input), session)
	if err == nil {
		t.Fatal("expected error from RelayStreamChutes")
	}
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("error should wrap ErrDecryptionFailed, got: %v", err)
	}

	body := rec.Body.String()
	t.Logf("unparseable event response: status=%d body=%q chunks=%d", rec.Code, body, stats.Chunks)

	// Pre-header: no HTTP response written (caller writes after retries).
	if rec.Body.Len() != 0 {
		t.Errorf("expected empty body for pre-header error, got: %s", body)
	}
	if stats.Chunks != 0 {
		t.Errorf("chunks = %d, want 0 (stream should abort before any chunks)", stats.Chunks)
	}
}

func TestRelayStreamChutes_DoneWithoutChunks(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	defer session.Zero()
	kemCtB64, _ := simulateServerStreamInit(t, session)
	initJSON, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	input := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", initJSON)

	rec := httptest.NewRecorder()
	stats, err := RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(input), session)

	if err != nil || !stats.EndMarkerSeen || stats.Chunks != 0 || rec.Body.Len() != 0 {
		t.Error("expected an observed marker without delivery or decrypted chunks")
	}
}

func TestRelayStreamChutes_AuthenticatedDoneOnlyChunk(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	defer session.Zero()

	kemCtB64, streamKey := simulateServerStreamInit(t, session)
	initJSON, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	encrypted, err := encryptStreamChunkChutes([]byte("data: [DONE]\n\n"), streamKey)
	if err != nil {
		t.Fatalf("encryptStreamChunkChutes: %v", err)
	}
	chunkJSON, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(encrypted)})
	input := fmt.Sprintf("data: %s\n\ndata: %s\n\n", initJSON, chunkJSON)

	rec := httptest.NewRecorder()
	stats, err := RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(input), session)
	if err != nil {
		t.Fatalf("RelayStreamChutes: %v", err)
	}
	if stats.Chunks != 1 || !stats.EndMarkerSeen {
		t.Fatalf("stats = %+v, want Chunks=1 EndMarkerSeen=true", stats)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", got)
	}
	if got := rec.Body.String(); got != "data: [DONE]\n\n" {
		t.Fatalf("body = %q, want %q", got, "data: [DONE]\n\n")
	}
}

func TestRelayNonStreamChutes_DecryptError_NoResponse(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	// Send garbage that will fail decryption.
	rec := httptest.NewRecorder()
	_, err = RelayNonStreamChutes(context.Background(), rec, strings.NewReader("not-encrypted"), session)
	if err == nil {
		t.Fatal("expected error from RelayNonStreamChutes")
	}
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("error should wrap ErrDecryptionFailed, got: %v", err)
	}

	// Decryption errors should not write an HTTP response (caller handles it).
	if rec.Body.Len() != 0 {
		t.Errorf("expected empty body for decryption error, got: %s", rec.Body.String())
	}
}

func TestRelayStreamChutes_ScannerError_ReturnsRelayFailed(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	rec := httptest.NewRecorder()
	_, err = RelayStreamChutes(context.Background(), slog.Default(), rec, &failReader{}, session)
	if err == nil {
		t.Fatal("expected non-nil error on scanner failure")
	}
	if !errors.Is(err, ErrRelayFailed) {
		t.Errorf("error should wrap ErrRelayFailed, got: %v", err)
	}
}

// --------------------------------------------------------------------------
// DecryptChutesInitEvent error branches
// --------------------------------------------------------------------------

func TestHandleChutesInit_InvalidJSON(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	// Pass invalid JSON (not a string) — json.Unmarshal will fail.
	_, err = DecryptChutesInitEvent(json.RawMessage(`{invalid}`), session)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	t.Logf("DecryptChutesInitEvent invalid JSON: %v", err)
}

func TestHandleChutesInit_DecryptFail(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	// Pass a valid base64 string but wrong KEM ciphertext (too short).
	badKEM := base64.StdEncoding.EncodeToString([]byte("bad-kem-ciphertext"))
	raw, _ := json.Marshal(badKEM)
	_, err = DecryptChutesInitEvent(raw, session)
	if err == nil {
		t.Fatal("expected error for bad KEM ciphertext")
	}
	t.Logf("DecryptChutesInitEvent decrypt fail: %v", err)
}

// --------------------------------------------------------------------------
// DecryptChutesChunkEvent error branches
// --------------------------------------------------------------------------

func TestHandleChutesChunk_InvalidJSON(t *testing.T) {
	_, err := DecryptChutesChunkEvent(json.RawMessage(`{invalid}`), make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	t.Logf("DecryptChutesChunkEvent invalid JSON: %v", err)
}

func TestHandleChutesChunk_InvalidBase64(t *testing.T) {
	raw, _ := json.Marshal("!!!not-base64!!!")
	_, err := DecryptChutesChunkEvent(raw, make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for invalid base64")
	}
	t.Logf("DecryptChutesChunkEvent invalid base64: %v", err)
}

func TestHandleChutesChunk_DecryptFail(t *testing.T) {
	// Valid base64 but wrong content — decryption will fail.
	badPayload := base64.StdEncoding.EncodeToString([]byte("bad-payload-too-short"))
	raw, _ := json.Marshal(badPayload)
	_, err := DecryptChutesChunkEvent(raw, make([]byte, 32))
	if err == nil {
		t.Fatal("expected error for bad ciphertext")
	}
	t.Logf("DecryptChutesChunkEvent decrypt fail: %v", err)
}

func TestRelayNonStreamChutes_ReadError_ReturnsRelayFailed(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}

	rec := httptest.NewRecorder()
	_, err = RelayNonStreamChutes(context.Background(), rec, &failReader{}, session)
	if err == nil {
		t.Fatal("expected non-nil error on read failure")
	}
	if !errors.Is(err, ErrRelayFailed) {
		t.Errorf("error should wrap ErrRelayFailed, got: %v", err)
	}
	if rec.Body.Len() != 0 {
		t.Fatal("relay wrote error before transport decision")
	}
	WriteRelayError(rec, err)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
	t.Logf("RelayNonStreamChutes read error: %v", err)
}

// noFlusherWriter wraps httptest.ResponseRecorder but does NOT implement
// http.Flusher, so w.(http.Flusher) returns !ok.
type noFlusherWriter struct {
	w *httptest.ResponseRecorder
}

func (n *noFlusherWriter) Header() http.Header         { return n.w.Header() }
func (n *noFlusherWriter) Write(b []byte) (int, error) { return n.w.Write(b) }
func (n *noFlusherWriter) WriteHeader(code int)        { n.w.WriteHeader(code) }

func TestRelayStreamChutes_NoFlusher(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	body := strings.NewReader("data: [DONE]\n\n")
	_, err = RelayStreamChutes(context.Background(), slog.Default(), &noFlusherWriter{httptest.NewRecorder()}, body, session)
	t.Logf("NoFlusher error: %v", err)
	if !errors.Is(err, ErrRelayFailed) {
		t.Errorf("expected ErrRelayFailed, got: %v", err)
	}
}

func TestRelayStreamChutes_InitError(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	// e2e_init with a too-short KEM ciphertext — DecryptStreamInitChutes will fail.
	badKEM := base64.StdEncoding.EncodeToString([]byte("bad-kem-ciphertext"))
	initEvent, _ := json.Marshal(map[string]string{"e2e_init": badKEM})
	body := strings.NewReader("data: " + string(initEvent) + "\n\n")
	rec := httptest.NewRecorder()
	_, err = RelayStreamChutes(context.Background(), slog.Default(), rec, body, session)
	t.Logf("InitError: %v", err)
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("expected ErrDecryptionFailed, got: %v", err)
	}
}

func TestRelayStreamChutes_ChunkError(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	kemCtB64, _ := simulateServerStreamInit(t, session)
	// Valid init event followed by a bad e2e chunk.
	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	badChunk, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString([]byte("tooshort"))})
	body := strings.NewReader("data: " + string(initEvent) + "\n\ndata: " + string(badChunk) + "\n\n")
	rec := httptest.NewRecorder()
	_, err = RelayStreamChutes(context.Background(), slog.Default(), rec, body, session)
	t.Logf("ChunkError: %v", err)
	if !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("expected ErrDecryptionFailed, got: %v", err)
	}
}

func TestRelayStreamChutes_UsageWithTokens(t *testing.T) {
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	kemCtB64, streamKey := simulateServerStreamInit(t, session)
	sse := buildChutesSSE(t, kemCtB64, streamKey, []string{`{"choices":[{"delta":{"content":"hi"}}]}`})
	// Insert a usage event with completion_tokens > 0 before [DONE].
	usageEvent, _ := json.Marshal(map[string]any{"usage": map[string]int{"completion_tokens": 42}})
	sse = strings.Replace(sse, "data: [DONE]\n\n", "data: "+string(usageEvent)+"\n\ndata: [DONE]\n\n", 1)

	rec := httptest.NewRecorder()
	stats, err := RelayStreamChutes(context.Background(), slog.Default(), rec, strings.NewReader(sse), session)
	t.Logf("UsageWithTokens: err=%v stats=%+v", err, stats)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if stats.Tokens != 42 {
		t.Errorf("stats.Tokens = %d, want 42", stats.Tokens)
	}
	if !strings.Contains(rec.Body.String(), "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n") {
		t.Errorf("bare JSON chunk was not framed as SSE data event: %q", rec.Body.String())
	}
}

func TestRelayNonStreamChutes_RejectsOversizeBlob(t *testing.T) {
	t.Parallel()
	session, err := NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	defer session.Zero()

	oversize := bytes.NewReader(make([]byte, (10<<20)+1))
	rec := httptest.NewRecorder()
	_, err = RelayNonStreamChutes(context.Background(), rec, oversize, session)
	if !errors.Is(err, ErrRelayFailed) {
		t.Fatalf("err = %v, want ErrRelayFailed", err)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("err = %q, want oversize message", err)
	}
	if rec.Body.Len() != 0 {
		t.Fatal("relay wrote error before transport decision")
	}
	WriteRelayError(rec, err)
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", rec.Code)
	}
}

func TestChutesMixedStreamEvents(t *testing.T) {
	s, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	init, key := simulateServerStreamInit(t, s)
	defer clear(key)
	prefix := strings.TrimSuffix(buildChutesSSE(t, init, key, []string{"data: {\"id\":\"first\"}\n\n"}), "data: [DONE]\n\n")
	mixed, err := encryptStreamChunkChutes([]byte("data: forbidden\n\n"), key)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"usage":{},"e2e_error":"private"}`,
		`{"usage":{},"E2E_ERROR":"private"}`,
		`{"usage":{},"e2e_error":null}`,
		`{"usage":{},"u\u0073age":{}}`,
		`{"e2e_init":"` + init + `","e2e_error":"private"}`,
		`{"e2e":"` + base64.StdEncoding.EncodeToString(mixed) + `","e2e_error":"private"}`,
	} {
		for _, start := range []string{"", prefix} {
			w := httptest.NewRecorder()
			stats, err := RelayStreamChutes(t.Context(), slog.Default(), w, strings.NewReader(start+"data: "+bad+"\n\ndata: [DONE]\n\n"), s)
			if !errors.Is(err, ErrDecryptionFailed) || stats.EndMarkerSeen || strings.Contains(err.Error(), "private") {
				t.Error("accepted ambiguous Chutes event or exposed diagnostic")
			}
			WriteRelayError(w, err)
			out := w.Body.String()
			if strings.Contains(out, "forbidden") || strings.Contains(out, "private") || strings.Contains(out, "[DONE]") || start == "" && out != "" || start != "" && (!strings.Contains(out, "first") || !strings.Contains(out, "event: error")) {
				t.Error("wrong client output after mixed event")
			}
		}
	}

	// Malformed usage metadata fails as a schema/relay error rather than
	// ErrDecryptionFailed so it does not trigger crypto retries or evict
	// a valid authorization.
	for _, badUsage := range []string{
		`{"usage":null}`,
		`{"usage":{"completion_tokens":"x"}}`,
		`{"usage":{"completion_tokens":null}}`,
		`{"usage":{"completion_tokens":-1}}`,
	} {
		for _, start := range []string{"", prefix} {
			w := httptest.NewRecorder()
			stats, err := RelayStreamChutes(t.Context(), slog.Default(), w, strings.NewReader(start+"data: "+badUsage+"\n\ndata: [DONE]\n\n"), s)
			if !errors.Is(err, ErrRelayFailed) || errors.Is(err, ErrDecryptionFailed) || stats.EndMarkerSeen {
				t.Errorf("usage %s (start=%v): err=%v, want ErrRelayFailed without ErrDecryptionFailed", badUsage, start != "", err)
			}
		}
	}
}

func TestChutesStreamCompletion(t *testing.T) {
	s, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	init, key := simulateServerStreamInit(t, s)
	defer clear(key)
	const done = "data: [DONE]\n\n"
	const usage = "data: {\"usage\":{}}\n\n"
	for _, tc := range []struct {
		name       string
		inner      []string
		tail       string
		fail, seen bool
	}{
		{"clean EOF", nil, "", false, false},
		{"outer", nil, done + ": ok\r\n", false, true},
		{"split inner", []string{"da", "ta:[DO", "NE]\r", "\n\n"}, usage, false, true},
		{"both", []string{done}, usage + done, false, true},
		{"outer error", nil, "event: error\r" + usage + done, true, false},
		{"late error", []string{done}, done + "data: {\"e2e_error\":\"private\"}\n", true, true},
		{"unterminated data before outer", []string{"data: invalid"}, done, true, true},
		{"duplicate outer", nil, done + done, true, true},
		{"nested split", []string{"data: {\"delta\":", "{}", "}\n\n"}, done, false, true},
		{"invalid split", []string{"data: ", "{}", "{}\n\n"}, done, true, false},
		{"inner JSON error", []string{"data: {\"error\":\"private\"}\n\n"}, done, true, false},
		{"inner null error", []string{"data: {\"error\":null}\n\n"}, done, true, false},
		{"missing separator", []string{"data: {}\n"}, done, false, true},
		{"missing separator before error", []string{"data: {}\n"}, "event: error\n", true, false},
		{"inner error", []string{"eve", "nt: error\ndata: private\n\n"}, done, true, false},
		{"inner tail", []string{done + "data: private\n\n"}, done, true, true},
		{"pending inner", []string{"data: priv"}, "event: error\n", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.TrimSuffix(buildChutesSSE(t, init, key, append([]string{"data: {\"id\":\"first\"}\n\n"}, tc.inner...)), done) + tc.tail
			w := httptest.NewRecorder()
			stats, err := RelayStreamChutes(t.Context(), slog.Default(), w, strings.NewReader(input), s)
			if tc.fail && (!errors.Is(err, ErrRelayFailed) || errors.Is(err, ErrDecryptionFailed)) || !tc.fail && err != nil {
				t.Fatal("wrong completion result")
			}
			WriteRelayError(w, err)
			out := w.Body.String()
			if strings.Contains(out, "{}\ndata: [DONE]") || strings.Contains(out, "{}\nevent: error") {
				t.Error("terminal event joined previous data")
			}
			wantMarkers := 0
			if tc.seen && !tc.fail {
				wantMarkers = 1
			}
			if stats.EndMarkerSeen != tc.seen || strings.Count(out, "[DONE]") != wantMarkers || strings.Contains(out, "priv") || !strings.Contains(out, "first") || strings.Contains(out, "event: error") != tc.fail {
				t.Error("wrong marker, content or failure delivery")
			}
		})
	}
}

func TestChutesDefersFailureSeparator(t *testing.T) {
	s, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	init, key := simulateServerStreamInit(t, s)
	defer clear(key)
	body := strings.TrimSuffix(buildChutesSSE(t, init, key, []string{"data: {}\n"}), "data: [DONE]\n\n") + "data: {\"e2e_error\":\"private\"}\n"
	w := httptest.NewRecorder()
	_, err = RelayStreamChutes(t.Context(), slog.Default(), w, strings.NewReader(body), s)
	if !errors.Is(err, ErrDecryptionFailed) || w.Body.String() != "data: {}\n" {
		t.Fatal("relay wrote after detecting failure before invalidation")
	}
	WriteRelayError(w, err)
	if !strings.Contains(w.Body.String(), "\n\nevent: error\n") {
		t.Error("error requires a separate event")
	}
}

func TestRelayStreamChutes_FirstChunkInnerErrorReturns502(t *testing.T) {
	s, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()
	init, key := simulateServerStreamInit(t, s)
	defer clear(key)

	for _, tc := range []struct {
		name  string
		inner string
	}{
		{"inner error object", "data: {\"error\":\"private\"}\n\n"},
		{"invalid inner json", "data: not-json\n\n"},
		{"non-sse bare text", "not-sse-line\n\n"},
		{"inner error event", "event: error\ndata: private\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := buildChutesSSE(t, init, key, []string{tc.inner})
			rec := httptest.NewRecorder()
			_, err := RelayStreamChutes(t.Context(), slog.Default(), rec, strings.NewReader(input), s)
			if !errors.Is(err, ErrRelayFailed) || errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("err = %v, want ErrRelayFailed without ErrDecryptionFailed", err)
			}
			if rec.Flushed || rec.Body.Len() != 0 {
				t.Fatalf("headers or body committed before inner line validation: flushed=%v body=%q", rec.Flushed, rec.Body.String())
			}
			WriteRelayError(rec, err)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
			if strings.Contains(rec.Body.String(), "event: error") || strings.Contains(rec.Body.String(), "private") {
				t.Fatalf("unexpected body %q", rec.Body.String())
			}
		})
	}
}

func TestRelayStreamChutes_EmptyStreamWithoutInitFailsClosed(t *testing.T) {
	s, err := NewChutesSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Zero()

	for _, tc := range []struct {
		name  string
		input string
	}{
		{"zero bytes", ""},
		{"comment only", ": keepalive\n\n"},
		{"done without init", "data: [DONE]\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			_, err := RelayStreamChutes(t.Context(), slog.Default(), rec, strings.NewReader(tc.input), s)
			if !errors.Is(err, ErrRelayFailed) || errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("err = %v, want ErrRelayFailed without ErrDecryptionFailed", err)
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("unexpected body before WriteRelayError: %q", rec.Body.String())
			}
			WriteRelayError(rec, err)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", rec.Code)
			}
		})
	}
}
