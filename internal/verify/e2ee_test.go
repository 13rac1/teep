package verify

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

func TestE2EESSEChunk_KnownVLLMAndSGLangFields(t *testing.T) {
	const raw = `{
		"id": "chatcmpl-1",
		"object": "chat.completion.chunk",
		"created": 1796012000,
		"model": "z-ai/glm-5.3-flash",
		"kv_transfer_params": null,
		"prompt_text": null,
		"choices": [{
			"index": 0,
			"delta": {"content": "deadbeef"},
			"finish_reason": null,
			"logprobs": null,
			"stop_reason": null,
			"token_ids": null,
			"weight_versions": null
		}]
	}`
	var chunk e2eeSSEChunk
	unknown, missing, err := jsonstrict.Unmarshal([]byte(raw), &chunk)
	if err != nil {
		t.Fatalf("jsonstrict.Unmarshal: %v", err)
	}
	if len(unknown) != 0 {
		t.Errorf("unexpected unknown fields: %v", unknown)
	}
	if len(missing) != 0 {
		t.Errorf("unexpected missing fields: %v", missing)
	}
}

func TestVerifyE2EEStreamResponse_DeduplicatesUnknownFieldWarnings(t *testing.T) {
	t.Parallel()

	session, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}
	defer session.Zero()
	if err := session.SetModelKey(session.ClientPubKeyHex()); err != nil {
		t.Fatalf("SetModelKey: %v", err)
	}

	ct1, err := e2ee.EncryptVenice([]byte("hello "), session.ModelPubKey())
	if err != nil {
		t.Fatalf("EncryptVenice chunk 1: %v", err)
	}
	ct2, err := e2ee.EncryptVenice([]byte("world"), session.ModelPubKey())
	if err != nil {
		t.Fatalf("EncryptVenice chunk 2: %v", err)
	}

	sseBody := fmt.Sprintf(
		"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"z_extra\":1,\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"a_extra\":true}]}\n\n"+
			"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"z_extra\":2,\"m_extra\":3,\"choices\":[{\"index\":0,\"delta\":{\"content\":%q},\"a_extra\":false,\"logprobs\":{}}]}\n\n"+
			"data: [DONE]\n\n",
		ct1, ct2,
	)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(sseBody)),
	}
	res := verifyE2EEStreamResponse(resp, session, "venice", logger)
	if res == nil || !res.Attempted || res.Err != nil {
		t.Fatalf("verifyE2EEStreamResponse = %+v, want Attempted=true Err=nil", res)
	}

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected two warning lines, got %d:\n%s", len(lines), logBuf.String())
	}
	line := lines[0]
	for _, want := range []string{
		`level=WARN`,
		`msg="unexpected JSON fields"`,
		`fields="[choices[0].a_extra m_extra z_extra]"`,
		`label="e2ee SSE chunk"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("warning line %q missing %q", line, want)
		}
	}
	if !strings.Contains(lines[1], "SSE probe did not verify encryption of response fields") ||
		!strings.Contains(lines[1], "choices[0].logprobs") {
		t.Errorf("missing diagnostic for unverified logprobs: %q", lines[1])
	}
}

func TestSSEFieldDiagnosticsLimits(t *testing.T) {
	t.Parallel()

	var diagnostics sseFieldDiagnostics
	longPath := strings.Repeat("a", 257)
	diagnostics.add([]string{longPath})
	for i := range 65 {
		diagnostics.add([]string{fmt.Sprintf("field_%d", i)})
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	diagnostics.warn(logger, "unexpected JSON fields", "e2ee SSE chunk")
	if _, found := diagnostics.paths[longPath]; found {
		t.Error("diagnostics retained an oversized field path")
	}
	if len(diagnostics.paths) != 64 || !strings.Contains(logs.String(), "truncated=true") {
		t.Fatalf("expected 64 retained paths and a truncation warning, got %d retained paths and %q", len(diagnostics.paths), logs.String())
	}
}

// --------------------------------------------------------------------------
// testE2EE early-exit paths
// --------------------------------------------------------------------------

func TestTestE2EE_SkipNonE2EEProvider(t *testing.T) {
	raw := &attestation.RawAttestation{SigningKey: "04aabb"}
	cp := &config.Provider{APIKey: "key"}
	got := testE2EE(context.Background(), raw, &provider.Provider{Name: "neardirect", E2EETest: provider.E2EETestNone}, cp, "model", false)
	if got != nil {
		t.Errorf("testE2EE for a provider without an E2EE test request should return nil, got %+v", got)
	}
}

// E2EE v2 encrypts only to the ACI/1 gateway key: a dstack response of
// Phala Cloud or NanoGPT fails the E2EE test before any request is sent.
func TestTestE2EE_ACIv2RequiresACI1(t *testing.T) {
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatDstack, SigningKey: "04" + strings.Repeat("ab", 64)}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://invalid.example"}
	for _, name := range []string{"phalacloud", "nanogpt"} {
		got := testE2EE(context.Background(), raw, testProvider(t, name, cp.BaseURL), cp, "model", false)
		if got == nil || !got.Attempted || got.Err == nil || !strings.Contains(got.Err.Error(), "requires an ACI/1 attestation") {
			t.Errorf("%s: testE2EE = %+v, want an ACI/1 requirement failure", name, got)
		}
	}
}

func TestTestE2EE_SkipNoSigningKey(t *testing.T) {
	raw := &attestation.RawAttestation{SigningKey: ""}
	cp := &config.Provider{APIKey: "key"}
	got := testE2EE(context.Background(), raw, testProvider(t, "venice", "https://127.0.0.1:1"), cp, "model", false)
	if got != nil {
		t.Errorf("testE2EE with no signing key should return nil, got %+v", got)
	}
}

func TestTestE2EE_SkipOffline(t *testing.T) {
	raw := &attestation.RawAttestation{SigningKey: "04aabb"}
	cp := &config.Provider{APIKey: "key"}
	got := testE2EE(context.Background(), raw, testProvider(t, "venice", "https://127.0.0.1:1"), cp, "model", true)
	if got == nil {
		t.Fatal("testE2EE in offline mode should return non-nil result")
	}
	if got.Attempted {
		t.Error("should not be Attempted in offline mode")
	}
	if got.Detail == "" {
		t.Error("should have Detail explaining offline skip")
	}
}

func TestTestE2EE_NoAPIKey(t *testing.T) {
	raw := &attestation.RawAttestation{SigningKey: "04aabb"}
	cp := &config.Provider{APIKey: ""}
	got := testE2EE(context.Background(), raw, testProvider(t, "venice", "https://127.0.0.1:1"), cp, "model", false)
	if got == nil {
		t.Fatal("testE2EE with no API key should return non-nil result")
	}
	if !got.NoAPIKey {
		t.Error("NoAPIKey should be true")
	}
	if got.APIKeyEnv != "VENICE_API_KEY" {
		t.Errorf("APIKeyEnv = %q, want %q", got.APIKeyEnv, "VENICE_API_KEY")
	}
}

// --------------------------------------------------------------------------
// testE2EEChutes early-exit paths
// --------------------------------------------------------------------------

func TestTestE2EEChutes_MissingInstanceID(t *testing.T) {
	raw := &attestation.RawAttestation{
		SigningKey: "dGVzdA==",
		InstanceID: "",
		E2ENonce:   "nonce-token",
	}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://example.com"}
	got := testE2EEChutes(context.Background(), raw, cp, "/v1/chat/completions", "model")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Fatal("expected error for missing instance_id")
	}
	if !strings.Contains(got.Err.Error(), "instance_id") {
		t.Errorf("error should mention instance_id, got: %v", got.Err)
	}
}

func TestTestE2EEChutes_MissingE2ENonce(t *testing.T) {
	raw := &attestation.RawAttestation{
		SigningKey: "dGVzdA==",
		InstanceID: "inst-1",
		E2ENonce:   "",
	}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://example.com"}
	got := testE2EEChutes(context.Background(), raw, cp, "/v1/chat/completions", "model")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if got.Err == nil {
		t.Fatal("expected error for missing e2e_nonce")
	}
	if !strings.Contains(got.Err.Error(), "e2e_nonce") {
		t.Errorf("error should mention e2e_nonce, got: %v", got.Err)
	}
}

func TestTestE2EEChutes_MissingChuteID(t *testing.T) {
	raw := &attestation.RawAttestation{
		SigningKey: "dGVzdA==",
		InstanceID: "inst-1",
		E2ENonce:   "nonce-token",
		ChuteID:    "",
	}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://example.com"}
	got := testE2EEChutes(context.Background(), raw, cp, "/v1/chat/completions", "human-readable-model-name")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if got.Err == nil {
		t.Fatal("expected error for missing chute_id")
	}
	if !strings.Contains(got.Err.Error(), "chute_id") {
		t.Errorf("error should mention chute_id, got: %v", got.Err)
	}
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest
// --------------------------------------------------------------------------

func TestDoE2EEChutesStreamTest(t *testing.T) {
	// Generate a server-side ML-KEM-768 key pair.
	serverDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	serverEncap := serverDecap.EncapsulationKey()
	serverPubB64 := base64.StdEncoding.EncodeToString(serverEncap.Bytes())

	// Build encrypted request body to get the client session.
	body, _ := json.Marshal(map[string]any{
		"model":    "test-model",
		"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":   true,
	})
	_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
	if err != nil {
		t.Fatalf("EncryptChatRequestChutes: %v", err)
	}
	defer session.Zero()

	// Simulate server-side stream: KEM encapsulate against client's pub key,
	// derive stream key, encrypt chunks.
	clientPubB64 := session.MLKEMClientPubKeyBase64()
	clientPubBytes, _ := base64.StdEncoding.DecodeString(clientPubB64)
	clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
	if err != nil {
		t.Fatalf("parse client encap key: %v", err)
	}

	sharedSecret, kemCt := clientEncapKey.Encapsulate()
	streamKey := deriveStreamKeyForTest(t, sharedSecret, kemCt)
	kemCtB64 := base64.StdEncoding.EncodeToString(kemCt)

	// Encrypt two JSON chunks.
	chunk1 := `{"choices":[{"delta":{"content":"Hello"}}]}`
	chunk2 := `{"choices":[{"delta":{"content":"!"}}]}`
	enc1 := encryptChunkForTest(t, []byte(chunk1), streamKey)
	enc2 := encryptChunkForTest(t, []byte(chunk2), streamKey)

	// Build mock SSE response.
	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	e2e1, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(enc1)})
	e2e2, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(enc2)})

	sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: %s\n\ndata: [DONE]\n\n",
		initEvent, e2e1, e2e2)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err != nil {
		t.Fatalf("doE2EEChutesStreamTest error: %v", result.Err)
	}
	if !result.Attempted {
		t.Error("Attempted should be true")
	}
	if !strings.Contains(result.Detail, "2 encrypted chunks") {
		t.Errorf("Detail should mention 2 encrypted chunks, got: %s", result.Detail)
	}
}

func TestDoE2EEChutesStreamTest_NoE2EInit(t *testing.T) {
	e2eEvent, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString([]byte("garbage"))})
	sseBody := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", e2eEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	session, _ := e2ee.NewChutesSession()
	defer session.Zero()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err == nil {
		t.Fatal("expected error for e2e event before e2e_init")
	}
	if !strings.Contains(result.Err.Error(), "before e2e_init") {
		t.Errorf("error should mention missing e2e_init, got: %v", result.Err)
	}
}

func TestDoE2EEChutesStreamTest_E2EError(t *testing.T) {
	const apiKey = "chutes-secret-api-key-123456"
	redacted := config.RedactKey(apiKey)

	t.Run("preserves bounded sanitized diagnostic and redacts API key", func(t *testing.T) {
		errEvent, _ := json.Marshal(map[string]string{
			"e2e_error": "upstream\tfailed for key " + apiKey + "\n" + strings.Repeat("x", 250),
		})
		sseBody := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", errEvent)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(sseBody))
		}))
		defer ts.Close()

		session, _ := e2ee.NewChutesSession()
		defer session.Zero()

		req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTest(req, session, apiKey)
		if result.Err == nil {
			t.Fatal("expected error for e2e_error event")
		}
		got := result.Err.Error()
		if !strings.HasPrefix(got, "server e2e_error: upstream failed for key "+redacted+" ") {
			t.Errorf("error should preserve sanitized diagnostic with redacted API key, got: %q", got)
		}
		if strings.Contains(got, apiKey) {
			t.Errorf("error must not leak API key, got: %q", got)
		}
		if strings.ContainsAny(got, "\t\n\r") {
			t.Errorf("error must not contain raw control characters, got: %q", got)
		}
		msgPart := strings.TrimPrefix(got, "server e2e_error: ")
		if len([]rune(msgPart)) > 200 {
			t.Errorf("error message length = %d runes, want <= 200", len([]rune(msgPart)))
		}
	})

	t.Run("empty or undecoded JSON error falls back to static error", func(t *testing.T) {
		errEvent, _ := json.Marshal(map[string]string{"e2e_error": `{"raw":"` + apiKey + `"}`})
		sseBody := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", errEvent)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(sseBody))
		}))
		defer ts.Close()

		session, _ := e2ee.NewChutesSession()
		defer session.Zero()

		req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTest(req, session, apiKey)
		if result.Err == nil {
			t.Fatal("expected error for e2e_error event")
		}
		if result.Err.Error() != "server e2e_error event" {
			t.Errorf("error = %q, want %q", result.Err.Error(), "server e2e_error event")
		}
	})
}

func TestDoE2EEChutesStreamTest_OmitsSensitiveData(t *testing.T) {
	t.Run("unparseable SSE event omits raw payload", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "data: not-json-secret-prompt-text\n\ndata: [DONE]\n\n")
		}))
		defer ts.Close()

		session, _ := e2ee.NewChutesSession()
		defer session.Zero()
		req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTest(req, session, "")
		if result.Err == nil {
			t.Fatal("expected parse error for malformed SSE event")
		}
		if !strings.Contains(result.Err.Error(), "parse SSE event") {
			t.Errorf("error should mention parse SSE event, got: %v", result.Err)
		}
		if strings.Contains(result.Err.Error(), "secret-prompt-text") {
			t.Errorf("error must not echo raw SSE event text, got: %v", result.Err)
		}
	})

	t.Run("non-JSON decrypted chunk omits plaintext", func(t *testing.T) {
		serverDecap, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatalf("generate ML-KEM key: %v", err)
		}
		serverPubB64 := base64.StdEncoding.EncodeToString(serverDecap.EncapsulationKey().Bytes())
		body, _ := json.Marshal(map[string]any{
			"model":    "test-model",
			"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
			"stream":   true,
		})
		_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
		if err != nil {
			t.Fatalf("EncryptChatRequestChutes: %v", err)
		}
		defer session.Zero()

		clientPubBytes, _ := base64.StdEncoding.DecodeString(session.MLKEMClientPubKeyBase64())
		clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
		if err != nil {
			t.Fatalf("parse client encap key: %v", err)
		}
		sharedSecret, kemCt := clientEncapKey.Encapsulate()
		streamKey := deriveStreamKeyForTest(t, sharedSecret, kemCt)
		encBad := encryptChunkForTest(t, []byte("secret-decrypted-model-output"), streamKey)

		initEvent, _ := json.Marshal(map[string]string{"e2e_init": base64.StdEncoding.EncodeToString(kemCt)})
		e2eBad, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(encBad)})
		sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", initEvent, e2eBad)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, sseBody)
		}))
		defer ts.Close()

		req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTest(req, session, "")
		if result.Err == nil {
			t.Fatal("expected error for non-JSON decrypted chunk")
		}
		if !strings.Contains(result.Err.Error(), "not valid JSON") {
			t.Errorf("error should mention not valid JSON, got: %v", result.Err)
		}
		if strings.Contains(result.Err.Error(), "secret-decrypted-model-output") {
			t.Errorf("error must not echo decrypted plaintext, got: %v", result.Err)
		}
	})

	t.Run("non-standard response header names are reported bounded without values", func(t *testing.T) {
		serverDecap, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatalf("generate ML-KEM key: %v", err)
		}
		serverPubB64 := base64.StdEncoding.EncodeToString(serverDecap.EncapsulationKey().Bytes())
		body, _ := json.Marshal(map[string]any{
			"model":    "test-model",
			"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
			"stream":   true,
		})
		_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
		if err != nil {
			t.Fatalf("EncryptChatRequestChutes: %v", err)
		}
		defer session.Zero()

		clientPubBytes, _ := base64.StdEncoding.DecodeString(session.MLKEMClientPubKeyBase64())
		clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
		if err != nil {
			t.Fatalf("parse client encap key: %v", err)
		}
		sharedSecret, kemCt := clientEncapKey.Encapsulate()
		streamKey := deriveStreamKeyForTest(t, sharedSecret, kemCt)
		encOK := encryptChunkForTest(t, []byte(`{"choices":[{"delta":{"content":"Hi"}}]}`), streamKey)

		initEvent, _ := json.Marshal(map[string]string{"e2e_init": base64.StdEncoding.EncodeToString(kemCt)})
		e2eOK, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(encOK)})
		sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", initEvent, e2eOK)

		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("X-Upstream-Debug", "secret-header-value")
			w.Header().Set("X-Alpha-Note", "another-secret-value")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, sseBody)
		}))
		defer ts.Close()

		ctx := withE2EERecorder(context.Background(), func(http.RoundTripper) http.RoundTripper { return ts.Client().Transport })
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTest(req, session, "")
		if result.Err != nil {
			t.Fatalf("doE2EEChutesStreamTest error: %v", result.Err)
		}
		if !strings.Contains(result.Detail, "1 encrypted chunks decrypted") {
			t.Errorf("Detail should confirm decrypted chunk count, got: %s", result.Detail)
		}
		if !strings.Contains(result.Detail, "non-standard response header names: X-Alpha-Note, X-Upstream-Debug") {
			t.Errorf("Detail should list sorted non-standard header names, got: %s", result.Detail)
		}
		for _, forbidden := range []string{"secret-header-value", "another-secret-value"} {
			if strings.Contains(result.Detail, forbidden) {
				t.Errorf("Detail must not echo non-standard header value %q, got: %s", forbidden, result.Detail)
			}
		}

		// Direct unit checks on header name bounds and token validation.
		hdrs := http.Header{
			"X-Long-" + strings.Repeat("a", 130): {"v"},
			"X-Bad\x00Name":                      {"v"},
		}
		for i := range 20 {
			hdrs[fmt.Sprintf("X-Extra-%02d", i)] = []string{"val"}
		}
		names, omitted := nonStandardResponseHeaderNames(hdrs)
		if len(names) != maxResponseHeaderNames {
			t.Errorf("len(names) = %d, want %d", len(names), maxResponseHeaderNames)
		}
		if omitted != 6 { // 4 overflow + 1 oversize + 1 control-char
			t.Errorf("omitted = %d, want 6", omitted)
		}
	})

	t.Run("unknown SSE event fields are deduplicated and bounded", func(t *testing.T) {
		serverDecap, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatalf("generate ML-KEM key: %v", err)
		}
		serverPubB64 := base64.StdEncoding.EncodeToString(serverDecap.EncapsulationKey().Bytes())
		body, _ := json.Marshal(map[string]any{
			"model":    "test-model",
			"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
			"stream":   true,
		})
		_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
		if err != nil {
			t.Fatalf("EncryptChatRequestChutes: %v", err)
		}
		defer session.Zero()

		clientPubBytes, _ := base64.StdEncoding.DecodeString(session.MLKEMClientPubKeyBase64())
		clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
		if err != nil {
			t.Fatalf("parse client encap key: %v", err)
		}
		sharedSecret, kemCt := clientEncapKey.Encapsulate()
		streamKey := deriveStreamKeyForTest(t, sharedSecret, kemCt)
		encOK := encryptChunkForTest(t, []byte(`{"choices":[{"delta":{"content":"Hi"}}]}`), streamKey)

		oversizedKey := strings.Repeat("k", 257)
		initEvent, _ := json.Marshal(map[string]any{
			"e2e_init":   base64.StdEncoding.EncodeToString(kemCt),
			"extra_meta": 1,
			oversizedKey: 1,
		})
		e2eOK, _ := json.Marshal(map[string]any{
			"e2e":        base64.StdEncoding.EncodeToString(encOK),
			"extra_meta": 2,
		})
		sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", initEvent, e2eOK)

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, sseBody)
		}))
		defer ts.Close()

		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
		req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
		result := doE2EEChutesStreamTestWithLogger(req, session, "", logger)
		if result.Err != nil {
			t.Fatalf("doE2EEChutesStreamTestWithLogger error: %v", result.Err)
		}
		lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected 1 deduplicated warning line, got %d:\n%s", len(lines), logBuf.String())
		}
		if !strings.Contains(lines[0], `fields=[extra_meta]`) || !strings.Contains(lines[0], `truncated=true`) || !strings.Contains(lines[0], `label="e2ee SSE event"`) {
			t.Errorf("unexpected warning line: %q", lines[0])
		}
		if strings.Contains(lines[0], oversizedKey) {
			t.Errorf("warning line must drop oversized field name: %q", lines[0])
		}
	})
}

func TestDoE2EEChutesStreamTest_HTTPError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer ts.Close()

	session, _ := e2ee.NewChutesSession()
	defer session.Zero()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err == nil {
		t.Fatal("expected error for HTTP 401")
	}
	if !strings.Contains(result.Err.Error(), "401") {
		t.Errorf("error should mention 401, got: %v", result.Err)
	}
}

// --------------------------------------------------------------------------
// doE2EEStreamTest
// --------------------------------------------------------------------------

// mockDecryptor is a test implementation of e2ee.Decryptor.
type mockDecryptor struct {
	encrypted        bool
	isEncryptedFn    func(string) bool
	decryptFn        func(string) ([]byte, error)
	requestPolicyFn  func(string) bool
	responsePolicyFn func(string, e2ee.EndpointType) bool
}

func (m *mockDecryptor) IsEncryptedChunk(val string) bool {
	if m.isEncryptedFn != nil {
		return m.isEncryptedFn(val)
	}
	return m.encrypted
}
func (m *mockDecryptor) Decrypt(val string) ([]byte, error) {
	if m.decryptFn != nil {
		return m.decryptFn(val)
	}
	return []byte("decrypted"), nil
}

func (m *mockDecryptor) IsRequestFieldEncrypted(fieldPath string) bool {
	if m.requestPolicyFn != nil {
		return m.requestPolicyFn(fieldPath)
	}
	switch fieldPath {
	case "role", "tool_call_id", "type", "id", "index":
		return false
	default:
		return true
	}
}
func (m *mockDecryptor) IsResponseFieldEncrypted(fieldPath string, endpoint e2ee.EndpointType) bool {
	if m.responsePolicyFn != nil {
		return m.responsePolicyFn(fieldPath, endpoint)
	}
	switch fieldPath {
	case "role", "finish_reason", "index", "object", "created", "id", "system_fingerprint":
		return false
	default:
		return true
	}
}
func (m *mockDecryptor) Zero() {}

func TestDoE2EEStreamTest_HTTPError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err == nil {
		t.Fatal("expected error for HTTP 401")
	}
	if !strings.Contains(result.Err.Error(), "401") {
		t.Errorf("error should mention 401, got: %v", result.Err)
	}
}

func TestDoE2EEStreamTest_FieldNotEncrypted(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":"plain-text"},"index":0,"finish_reason":null}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: false}, "venice")
	if result.Err == nil {
		t.Fatal("expected error for non-encrypted field")
	}
	if !strings.Contains(result.Err.Error(), "not recognised") {
		t.Errorf("error should mention 'not recognised', got: %v", result.Err)
	}
}

func TestDoE2EEStreamTest_NoEncryptedFields(t *testing.T) {
	// Only NonEncryptedFields in delta → encryptedCount stays 0.
	chunk := `{"choices":[{"delta":{"role":"assistant"},"index":0}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{isEncryptedFn: func(string) bool { return false }}, "venice")
	if result.Err == nil {
		t.Fatal("expected error when no encrypted content fields received")
	}
	if !strings.Contains(result.Err.Error(), "no encrypted content") {
		t.Errorf("error should mention 'no encrypted content', got: %v", result.Err)
	}
}

func TestDoE2EEStreamTest_Success(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":"encrypted-data"},"index":0,"finish_reason":null}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err != nil {
		t.Fatalf("unexpected error: %v", result.Err)
	}
	if !result.Attempted {
		t.Error("Attempted should be true")
	}
	if !strings.Contains(result.Detail, "1 encrypted fields") {
		t.Errorf("Detail should mention encrypted fields, got: %s", result.Detail)
	}
}

func TestDoE2EEStreamTest_NestedRequiredFieldNotEncrypted(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":"enc-content","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"plain-name","arguments":"{}"}}]}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return v == "enc-content" },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			switch fieldPath {
			case "content", "tool_calls[].function.name", "tool_calls[].function.arguments":
				return true
			default:
				return false
			}
		},
	}, "nearcloud")
	if result.Err == nil {
		t.Fatal("expected error for unencrypted nested required field")
	}
	if !strings.Contains(result.Err.Error(), "tool_calls[].function.") {
		t.Fatalf("error should mention nested tool_call function path, got: %v", result.Err)
	}
}

func TestDoE2EEStreamTest_NestedOptionalFieldPlaintextAllowed(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":"enc-content","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"plain-name","arguments":"{}"}}]}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return v == "enc-content" },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			return fieldPath == "content"
		},
	}, "venice")
	if result.Err != nil {
		t.Fatalf("unexpected error for optional nested plaintext fields: %v", result.Err)
	}
	if !strings.Contains(result.Detail, "1 encrypted fields") {
		t.Fatalf("detail should mention one encrypted field, got: %s", result.Detail)
	}
}

// --------------------------------------------------------------------------
// testE2EEVenice / testE2EENearCloud — error path (invalid signing key)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_RequiredPathArrivesAsArray verifies that
// verifyDeltaLeafEncryption fails closed when a field the policy declares as
// an encrypted leaf (e.g. logprobs.content[].bytes) arrives as a JSON array
// instead of an encrypted string.
func TestDoE2EEStreamTest_RequiredPathArrivesAsArray(t *testing.T) {
	// Simulate a response where logprobs.content[].bytes is a plaintext int array
	// instead of an encrypted string, while content is correctly encrypted.
	chunk := `{"choices":[{"delta":{"content":"enc-content","logprobs":{"content":[{"token":"enc-token","bytes":[104,101,108,108,111]}]}}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return v == "enc-content" || v == "enc-token" },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			switch fieldPath {
			case "content", "logprobs.content[].token", "logprobs.content[].bytes":
				return true
			case "logprobs", "logprobs.content", "logprobs.content[]":
				return false
			default:
				return false
			}
		},
	}, "nearcloud")
	if result.Err == nil {
		t.Fatal("expected error when required-encrypted path arrives as array")
	}
	if !strings.Contains(result.Err.Error(), "logprobs.content[].bytes") {
		t.Fatalf("error should mention the path logprobs.content[].bytes, got: %v", result.Err)
	}
}

func TestDoE2EEStreamTest_RequiredPathArrivesAsScalar(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":"enc-content","audio":{"data":true}}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return v == "enc-content" },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			switch fieldPath {
			case "content", "audio.data":
				return true
			default:
				return false
			}
		},
	}, "nearcloud")
	if result.Err == nil {
		t.Fatal("expected error when required-encrypted path arrives as scalar")
	}
	if !strings.Contains(result.Err.Error(), "audio.data") {
		t.Fatalf("error should mention the path audio.data, got: %v", result.Err)
	}
}

// TestDoE2EEStreamTest_MultimodalContentPartsArray verifies that
// verifyDeltaLeafEncryption accepts a multimodal content-parts array where the
// encrypted leaf is content[].text rather than the array container itself.
func TestDoE2EEStreamTest_MultimodalContentPartsArray(t *testing.T) {
	// Simulate a streaming response where content is a content-parts array and
	// content[].text holds the encrypted text.
	chunk := `{"choices":[{"delta":{"content":[{"type":"text","text":"enc-text"}]}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return v == "enc-text" },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			switch fieldPath {
			case "content", "content[].text":
				return true
			case "content[]":
				return false
			default:
				return false
			}
		},
	}, "nearcloud")
	if result.Err != nil {
		t.Fatalf("unexpected error for multimodal content-parts array: %v", result.Err)
	}
}

// TestDoE2EEStreamTest_ContentPartsArrayTextNotEncrypted verifies that
// verifyDeltaLeafEncryption fails closed when content is an array but content[].text
// is not marked as an encrypted field.
func TestDoE2EEStreamTest_ContentPartsArrayTextNotEncrypted(t *testing.T) {
	chunk := `{"choices":[{"delta":{"content":[{"type":"text","text":"plain-text"}]}}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{
		isEncryptedFn: func(v string) bool { return false },
		responsePolicyFn: func(fieldPath string, endpoint e2ee.EndpointType) bool {
			switch fieldPath {
			case "content":
				return true
			// content[].text is NOT marked encrypted — array should be rejected.
			default:
				return false
			}
		},
	}, "nearcloud")
	if result.Err == nil {
		t.Fatal("expected error when content is array but content[].text is not an encrypted field")
	}
}

func TestTestE2EEVenice_InvalidSigningKey(t *testing.T) {
	raw := &attestation.RawAttestation{SigningKey: "not-a-valid-secp256k1-key"}
	cp := &config.Provider{APIKey: "key", BaseURL: "http://localhost"}
	got := testE2EE(context.Background(), raw, testProvider(t, "venice", "https://127.0.0.1:1"), cp, "test-model", false)
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Error("expected error for invalid signing key")
	}
}

// TestTestE2EENeardirect_ResolveError tests the error path in testE2EENeardirect
// when the endpoint resolver fails (canceled context → immediate failure).
func TestStandaloneNearRouteResolveError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := &Options{ProviderName: "neardirect", Provider: &config.Provider{APIKey: "key", BaseURL: "https://completions.near.ai"}, ModelName: "nonexistent-model"}
	attester := withProvider(t, opts).prov.Attester
	route := provider.ResolvedRoute{}
	if _, err := standaloneAttesterForRoute(ctx, opts, attester, &route); err == nil {
		t.Fatal("canceled discovery succeeded")
	}
}

func TestStandaloneNearInvalidSigningKey(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://cloud-api.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	_, retry, err := testStandaloneInference(context.Background(), withProvider(t, &Options{ProviderName: "nearcloud", Provider: &config.Provider{APIKey: "key", E2EE: true}, ModelName: "model"}), route, &attestation.RawAttestation{SigningKey: "invalid"}, e2ee.NearModelKey{}, nil, nil)
	if err == nil || retry {
		t.Fatalf("invalid key: retry=%v err=%v", retry, err)
	}
}

// --------------------------------------------------------------------------
// testE2EEVenice — HTTP error path with valid key
// --------------------------------------------------------------------------

func TestTestE2EEVenice_HTTPError(t *testing.T) {
	// Create a Venice session and use its own public key as the "model" key.
	// This is the pattern used in the e2ee package's own tests.
	session, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatalf("NewVeniceSession: %v", err)
	}
	defer session.Zero()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer ts.Close()

	raw := &attestation.RawAttestation{SigningKey: session.ClientPubKeyHex()}
	cp := &config.Provider{APIKey: "key", BaseURL: ts.URL}
	got := testE2EEVenice(context.Background(), raw, cp, "/api/v1/chat/completions", "test-model")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Error("expected error from HTTP 401")
	}
	t.Logf("testE2EEVenice HTTP error: %v", got.Err)
}

// --------------------------------------------------------------------------
// testE2EENearAI — HTTP error path with valid Ed25519 key
// --------------------------------------------------------------------------

func TestStandaloneNearHTTPError(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Error("standalone inference did not negotiate HTTP/2")
			}
			if r.Header.Get("X-Encrypt-All-Fields") != "true" || r.Header.Get("Connection") != "" {
				t.Error("incorrect inference headers")
			}
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}))
		defer ts.Close()
		route, err := provider.NewResolvedRoute(ts.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
		identity, err := tlsct.NewTransportIdentity(route.Authority(), hex.EncodeToString(fp[:]))
		if err != nil {
			t.Fatal(err)
		}
		client, err := tlsct.NewSPKIPinnedHTTPClientWithTransport(0, tlsct.NewPooledTransport(), identity, tlsct.CTLive)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		_, retry, err := testStandaloneInference(context.Background(), withProvider(t, &Options{ProviderName: "nearcloud", Provider: &config.Provider{APIKey: "key", E2EE: true}, ModelName: "model"}), route, &attestation.RawAttestation{SigningKey: hex.EncodeToString(pub)}, standaloneTestModelKey(t, hex.EncodeToString(pub)), nil, client)
		if err == nil || retry {
			t.Fatalf("ordinary HTTP error: retry=%v err=%v", retry, err)
		}
	})
}

// --------------------------------------------------------------------------
// testE2EEChutes — encrypt error path with invalid signing key
// --------------------------------------------------------------------------

func TestTestE2EEChutes_InvalidSigningKey(t *testing.T) {
	raw := &attestation.RawAttestation{
		SigningKey: "not-a-valid-mlkem-key",
		InstanceID: "inst-1",
		E2ENonce:   "nonce-token",
		ChuteID:    "chute-uuid",
	}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://example.com"}
	got := testE2EEChutes(context.Background(), raw, cp, "/v1/chat/completions", "model")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Error("expected error for invalid signing key")
	}
	t.Logf("testE2EEChutes invalid key error: %v", got.Err)
}

func TestTestE2EEChutes_HTTPError(t *testing.T) {
	// Generate a valid ML-KEM-768 key to get past EncryptChatRequestChutes.
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("GenerateKey768: %v", err)
	}
	serverPubB64 := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer ts.Close()

	raw := &attestation.RawAttestation{
		SigningKey: serverPubB64,
		InstanceID: "inst-1",
		E2ENonce:   "nonce-token",
		ChuteID:    "chute-uuid",
	}
	cp := &config.Provider{APIKey: "key", BaseURL: ts.URL}
	got := testE2EEChutes(context.Background(), raw, cp, "/v1/chat/completions", "model")
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Error("expected error from HTTP 401")
	}
	t.Logf("testE2EEChutes HTTP error: %v", got.Err)
}

// --------------------------------------------------------------------------
// Test helpers
// --------------------------------------------------------------------------

func deriveStreamKeyForTest(t *testing.T, sharedSecret, ciphertext []byte) []byte {
	t.Helper()
	salt := ciphertext[:16]
	h := hkdf.New(sha256.New, sharedSecret, salt, []byte("e2e-stream-v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(h, key); err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	return key
}

func encryptChunkForTest(t *testing.T, plaintext, key []byte) []byte {
	t.Helper()
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("chacha20: %v", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("rand nonce: %v", err)
	}
	ct := aead.Seal(nil, nonce, plaintext, nil)
	wire := make([]byte, 0, len(nonce)+len(ct))
	wire = append(wire, nonce...)
	wire = append(wire, ct...)
	return wire
}

// --------------------------------------------------------------------------
// testE2EE switch — chutes dispatch path (L52-53)
// --------------------------------------------------------------------------

// TestTestE2EE_ChutesDispatch exercises the "chutes" case in the testE2EE
// switch by supplying a valid signing key and API key but no instance_id, so
// testE2EEChutes returns an error immediately after being called.
func TestTestE2EE_ChutesDispatch(t *testing.T) {
	t.Logf("testing chutes case in testE2EE switch (L52-53)")
	raw := &attestation.RawAttestation{
		SigningKey: "dGVzdA==",
		InstanceID: "", // causes testE2EEChutes to fail fast
	}
	cp := &config.Provider{APIKey: "key", BaseURL: "https://example.com"}
	got := testE2EE(context.Background(), raw, testProvider(t, "chutes", "https://127.0.0.1:1"), cp, "model", false)
	if got == nil {
		t.Fatal("expected non-nil result from chutes dispatch")
	}
	if !got.Attempted {
		t.Error("Attempted should be true")
	}
	if got.Err == nil {
		t.Fatal("expected error for missing instance_id")
	}
	if !strings.Contains(got.Err.Error(), "instance_id") {
		t.Errorf("error should mention instance_id, got: %v", got.Err)
	}
	t.Logf("chutes dispatch error: %v", got.Err)
}

// --------------------------------------------------------------------------
// doE2EEStreamTest — JSON parse error (L393-398)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_JSONParseError exercises the JSON unmarshal error path
// (L393-398) by serving an SSE line that is not valid JSON.
func TestDoE2EEStreamTest_JSONParseError(t *testing.T) {
	t.Logf("testing JSON parse error in doE2EEStreamTest (L393-398)")
	sseBody := "data: not-valid-json\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err == nil {
		t.Fatal("expected error for invalid JSON SSE chunk")
	}
	t.Logf("JSON parse error: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEStreamTest — empty choices (L401-402)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_EmptyChoices exercises the empty-choices continue path
// (L401-402): with no choices the chunk is skipped, encryptedCount stays 0,
// and the function returns "no encrypted content" at the end.
func TestDoE2EEStreamTest_EmptyChoices(t *testing.T) {
	t.Logf("testing empty choices path in doE2EEStreamTest (L401-402)")
	sseBody := `data: {"choices":[]}` + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err == nil {
		t.Fatal("expected error when all chunks have empty choices")
	}
	if !strings.Contains(result.Err.Error(), "no encrypted content") {
		t.Errorf("error should mention 'no encrypted content', got: %v", result.Err)
	}
	t.Logf("empty choices result: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEStreamTest — nil delta (L406-407)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_NilDelta exercises the nil-delta continue path
// (L406-407): with a null delta the chunk is skipped, encryptedCount stays 0,
// and the function returns "no encrypted content" at the end.
func TestDoE2EEStreamTest_NilDelta(t *testing.T) {
	t.Logf("testing nil delta path in doE2EEStreamTest (L406-407)")
	sseBody := `data: {"choices":[{"delta":null}]}` + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err == nil {
		t.Fatal("expected error when all chunks have null delta")
	}
	if !strings.Contains(result.Err.Error(), "no encrypted content") {
		t.Errorf("error should mention 'no encrypted content', got: %v", result.Err)
	}
	t.Logf("nil delta result: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEStreamTest — non-map delta (L410-415)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_NonMapDelta exercises the non-map-delta error path
// (L410-415): a delta that is a JSON number rather than an object causes the
// map[string]any type assertion to fail.
func TestDoE2EEStreamTest_NonMapDelta(t *testing.T) {
	t.Logf("testing non-map delta path in doE2EEStreamTest (L410-415)")
	sseBody := `data: {"choices":[{"delta":42}]}` + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, &mockDecryptor{encrypted: true}, "venice")
	if result.Err == nil {
		t.Fatal("expected error for non-map delta")
	}
	if !strings.Contains(result.Err.Error(), "delta") {
		t.Errorf("error should mention 'delta', got: %v", result.Err)
	}
	t.Logf("non-map delta error: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEStreamTest — decrypt error (L432-437)
// --------------------------------------------------------------------------

// TestDoE2EEStreamTest_DecryptError exercises the decrypt-failure path
// (L432-437): IsEncryptedChunk returns true so the field is treated as
// encrypted, but Decrypt returns an error.
func TestDoE2EEStreamTest_DecryptError(t *testing.T) {
	t.Logf("testing decrypt error path in doE2EEStreamTest (L432-437)")
	chunk := `{"choices":[{"delta":{"content":"encrypted-data"},"index":0}]}`
	sseBody := "data: " + chunk + "\n\ndata: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	dec := &mockDecryptor{
		encrypted: true,
		decryptFn: func(s string) ([]byte, error) {
			return nil, errors.New("simulated decrypt failure")
		},
	}
	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEStreamTest(req, dec, "venice")
	if result.Err == nil {
		t.Fatal("expected error from decrypt failure")
	}
	if !strings.Contains(result.Err.Error(), "decrypt") {
		t.Errorf("error should mention 'decrypt', got: %v", result.Err)
	}
	t.Logf("decrypt error: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — no e2e_init event (L325-327)
// --------------------------------------------------------------------------

// TestDoE2EEChutesStreamTest_NoE2EInitEvent exercises the missing-e2e_init
// error path (L325-327): the stream ends with only [DONE], so streamKey stays
// nil and the function returns "no e2e_init event received".
func TestDoE2EEChutesStreamTest_NoE2EInitEvent(t *testing.T) {
	t.Logf("testing no e2e_init event path in doE2EEChutesStreamTest (L325-327)")
	sseBody := "data: [DONE]\n\n"

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	session, err := e2ee.NewChutesSession()
	if err != nil {
		t.Fatalf("NewChutesSession: %v", err)
	}
	defer session.Zero()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err == nil {
		t.Fatal("expected error for missing e2e_init")
	}
	if !strings.Contains(result.Err.Error(), "no e2e_init event received") {
		t.Errorf("error should mention 'no e2e_init event received', got: %v", result.Err)
	}
	t.Logf("no e2e_init error: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — e2e_init received but no encrypted chunks (L328-330)
// --------------------------------------------------------------------------

// TestDoE2EEChutesStreamTest_NoEncryptedChunks exercises the zero-decrypted-
// chunks error path (L328-330): the stream has a valid e2e_init event but no
// subsequent e2e events, so decryptedChunks stays 0.
func TestDoE2EEChutesStreamTest_NoEncryptedChunks(t *testing.T) {
	t.Logf("testing no encrypted chunks path in doE2EEChutesStreamTest (L328-330)")

	// Build a session so we can produce a valid e2e_init event.
	body, _ := json.Marshal(map[string]any{
		"model":    "test-model",
		"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":   true,
	})
	// We need a real server ML-KEM key to encrypt against.
	serverDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	serverPubB64 := base64.StdEncoding.EncodeToString(serverDecap.EncapsulationKey().Bytes())

	_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
	if err != nil {
		t.Fatalf("EncryptChatRequestChutes: %v", err)
	}
	defer session.Zero()

	// Build a valid e2e_init using the client's public key.
	clientPubBytes, _ := base64.StdEncoding.DecodeString(session.MLKEMClientPubKeyBase64())
	clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
	if err != nil {
		t.Fatalf("parse client encap key: %v", err)
	}
	_, kemCt := clientEncapKey.Encapsulate()
	kemCtB64 := base64.StdEncoding.EncodeToString(kemCt)

	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	// No e2e events — only the init and DONE.
	sseBody := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", initEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err == nil {
		t.Fatal("expected error for no encrypted chunks")
	}
	if !strings.Contains(result.Err.Error(), "no encrypted chunks") {
		t.Errorf("error should mention 'no encrypted chunks', got: %v", result.Err)
	}
	t.Logf("no encrypted chunks error: %v", result.Err)
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — usage event path (L317-318)
// --------------------------------------------------------------------------

// TestDoE2EEChutesStreamTest_WithUsageEvent exercises the usage-event counter
// path (L317-318): the stream includes a usage event alongside valid e2e_init
// and e2e events, and the final detail string mentions the cleartext usage event.
func TestDoE2EEChutesStreamTest_WithUsageEvent(t *testing.T) {
	t.Logf("testing usage event path in doE2EEChutesStreamTest (L317-318)")

	// Build a valid Chutes session.
	serverDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	serverPubB64 := base64.StdEncoding.EncodeToString(serverDecap.EncapsulationKey().Bytes())

	body, _ := json.Marshal(map[string]any{
		"model":    "test-model",
		"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":   true,
	})
	_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
	if err != nil {
		t.Fatalf("EncryptChatRequestChutes: %v", err)
	}
	defer session.Zero()

	// Simulate the server encapsulating against the client's public key.
	clientPubBytes, _ := base64.StdEncoding.DecodeString(session.MLKEMClientPubKeyBase64())
	clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
	if err != nil {
		t.Fatalf("parse client encap key: %v", err)
	}
	sharedSecret, kemCt := clientEncapKey.Encapsulate()
	streamKey := deriveStreamKeyForTest(t, sharedSecret, kemCt)
	kemCtB64 := base64.StdEncoding.EncodeToString(kemCt)

	// Encrypt one chunk.
	enc := encryptChunkForTest(t, []byte(`{"choices":[{"delta":{"content":"Hi"}}]}`), streamKey)

	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	e2eEvent, _ := json.Marshal(map[string]string{"e2e": base64.StdEncoding.EncodeToString(enc)})
	usageEvent, _ := json.Marshal(map[string]any{"usage": map[string]int{"prompt_tokens": 5, "completion_tokens": 3}})

	sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: %s\n\ndata: [DONE]\n\n",
		initEvent, e2eEvent, usageEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	if result.Err != nil {
		t.Fatalf("unexpected error: %v", result.Err)
	}
	if !result.Attempted {
		t.Error("Attempted should be true")
	}
	if !strings.Contains(result.Detail, "usage events") {
		t.Errorf("Detail should mention usage events, got: %s", result.Detail)
	}
	t.Logf("usage event result detail: %s", result.Detail)
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — malformed JSON SSE event (L270-275, 2 stmts)
// --------------------------------------------------------------------------

func TestDoE2EEChutesStreamTest_MalformedEvent(t *testing.T) {
	// Send malformed JSON that can't be parsed as the event struct.
	sseBody := "data: {not valid json\n\ndata: [DONE]\n\n"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	session, _ := e2ee.NewChutesSession()
	defer session.Zero()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	t.Logf("doE2EEChutesStreamTest(malformed event): err=%v", result.Err)
	if result.Err == nil {
		t.Fatal("expected error for malformed SSE event")
	}
	if !strings.Contains(result.Err.Error(), "parse SSE event") {
		t.Errorf("error should mention parse failure, got: %v", result.Err)
	}
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — bad e2e_init value (L282-284, 1 stmt)
// --------------------------------------------------------------------------

func TestDoE2EEChutesStreamTest_BadE2EInit(t *testing.T) {
	// Valid base64 but wrong size (ML-KEM-768 ciphertext is 1088 bytes).
	shortCT := base64.StdEncoding.EncodeToString([]byte("too short"))
	initEvent, _ := json.Marshal(map[string]string{"e2e_init": shortCT})
	sseBody := fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", initEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	session, _ := e2ee.NewChutesSession()
	defer session.Zero()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	t.Logf("doE2EEChutesStreamTest(bad e2e_init): err=%v", result.Err)
	if result.Err == nil {
		t.Fatal("expected error for bad e2e_init")
	}
	if !strings.Contains(result.Err.Error(), "derive stream key") {
		t.Errorf("error should mention derive stream key, got: %v", result.Err)
	}
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — bad base64 in e2e field (L290-292, 1 stmt)
// --------------------------------------------------------------------------

func TestDoE2EEChutesStreamTest_InvalidBase64Chunk(t *testing.T) {
	// Set up proper server-side KEM for the e2e_init.
	serverDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	serverEncap := serverDecap.EncapsulationKey()
	serverPubB64 := base64.StdEncoding.EncodeToString(serverEncap.Bytes())

	body, _ := json.Marshal(map[string]any{
		"model":    "test-model",
		"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":   true,
	})
	_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
	if err != nil {
		t.Fatalf("EncryptChatRequestChutes: %v", err)
	}
	defer session.Zero()

	clientPubB64 := session.MLKEMClientPubKeyBase64()
	clientPubBytes, _ := base64.StdEncoding.DecodeString(clientPubB64)
	clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
	if err != nil {
		t.Fatalf("parse client encap key: %v", err)
	}
	_, kemCt := clientEncapKey.Encapsulate()
	kemCtB64 := base64.StdEncoding.EncodeToString(kemCt)

	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	// After valid init, send e2e with invalid base64.
	badChunkEvent, _ := json.Marshal(map[string]string{"e2e": "not-valid-base64!!"})
	sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", initEvent, badChunkEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	t.Logf("doE2EEChutesStreamTest(bad base64 chunk): err=%v", result.Err)
	if result.Err == nil {
		t.Fatal("expected error for bad base64 in e2e field")
	}
	if !strings.Contains(result.Err.Error(), "decode e2e chunk") {
		t.Errorf("error should mention decode failure, got: %v", result.Err)
	}
}

// --------------------------------------------------------------------------
// doE2EEChutesStreamTest — auth fail in e2e field (L294-296, 1 stmt)
// --------------------------------------------------------------------------

func TestDoE2EEChutesStreamTest_DecryptChunkFail(t *testing.T) {
	// Full KEM setup.
	serverDecap, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatalf("generate ML-KEM key: %v", err)
	}
	serverEncap := serverDecap.EncapsulationKey()
	serverPubB64 := base64.StdEncoding.EncodeToString(serverEncap.Bytes())

	body, _ := json.Marshal(map[string]any{"model": "test", "messages": []map[string]string{{"role": "user", "content": "hi"}}, "stream": true})
	_, session, err := e2ee.EncryptChatRequestChutes(body, serverPubB64)
	if err != nil {
		t.Fatalf("EncryptChatRequestChutes: %v", err)
	}
	defer session.Zero()

	clientPubB64 := session.MLKEMClientPubKeyBase64()
	clientPubBytes, _ := base64.StdEncoding.DecodeString(clientPubB64)
	clientEncapKey, err := mlkem.NewEncapsulationKey768(clientPubBytes)
	if err != nil {
		t.Fatalf("parse client encap key: %v", err)
	}
	_, kemCt := clientEncapKey.Encapsulate()
	kemCtB64 := base64.StdEncoding.EncodeToString(kemCt)

	initEvent, _ := json.Marshal(map[string]string{"e2e_init": kemCtB64})
	// Valid base64 but garbage data that fails ChaCha20-Poly1305 authentication.
	// Must be >= 28 bytes (nonce(12)+tag(16)) to pass the length check.
	garbled := make([]byte, 40)
	garbledB64 := base64.StdEncoding.EncodeToString(garbled)
	badChunkEvent, _ := json.Marshal(map[string]string{"e2e": garbledB64})
	sseBody := fmt.Sprintf("data: %s\n\ndata: %s\n\ndata: [DONE]\n\n", initEvent, badChunkEvent)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sseBody))
	}))
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL, http.NoBody)
	result := doE2EEChutesStreamTest(req, session, "")
	t.Logf("doE2EEChutesStreamTest(bad decrypt): err=%v", result.Err)
	if result.Err == nil {
		t.Fatal("expected error for bad e2e ciphertext")
	}
	if !strings.Contains(result.Err.Error(), "decrypt e2e chunk") {
		t.Errorf("error should mention decrypt failure, got: %v", result.Err)
	}
}

// A probe refused with a provider error names the provider's message in the
// e2ee_usable detail.
func TestStandaloneInferenceErrorMessage(t *testing.T) {
	const apiKey = "sk-probe-test-key-0123456789"
	const escapedKey = "sk-probe&key-0123456789"
	redacted := config.RedactKey(apiKey)
	escapedRedacted := config.RedactKey(escapedKey)
	straddlePrefix := strings.Repeat("a", 190) + " "
	for _, tc := range []struct {
		name, key, body, want, forbid string
	}{
		{"JSON message", apiKey, `{"error":{"message":"This API key's organization is not allowed to use this endpoint.","type":"forbidden"}}`,
			"upstream returned HTTP 403: This API key's organization is not allowed to use this endpoint.", ""},
		{"empty body", apiKey, "", "upstream returned HTTP 403", ""},
		{"quoted API key", apiKey, `{"error":{"message":"Incorrect API key provided: ` + apiKey + `"}}`,
			"upstream returned HTTP 403: Incorrect API key provided: " + redacted, apiKey},
		{"API key straddling 200-rune bound", apiKey, `{"error":{"message":"` + straddlePrefix + apiKey + `"}}`,
			"upstream returned HTTP 403: " + straddlePrefix + redacted, "probe-test-key"},
		{"JSON-escaped API key straddling 200-rune bound", escapedKey, `{"error":{"message":"` + straddlePrefix + `sk-probe\u0026key-0123456789"}}`,
			"upstream returned HTTP 403: " + straddlePrefix + escapedRedacted, "probe&key"},
		{"control-char interleaved API key straddling 200-rune bound", apiKey, `{"error":{"message":"` + straddlePrefix + `sk-probe\u0000-test-key-0123456789"}}`,
			"upstream returned HTTP 403: " + straddlePrefix + redacted, "probe-test-key"},
		{"oversize body over 64 KiB straddling boundary omits body", apiKey, strings.Repeat("\x00", 65520) + apiKey,
			"upstream returned HTTP 403", "sk-probe"},
		{"unrecognized JSON with escaped key omits body", escapedKey, `{"reason":"Invalid key: sk-probe\u0026key-0123456789"}`,
			"upstream returned HTTP 403", "sk-probe"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.body))}
			err := standaloneInferenceError(resp, nil, tc.key)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if tc.forbid != "" && strings.Contains(err.Error(), tc.forbid) {
				t.Fatalf("error = %v, must not contain %q", err, tc.forbid)
			}
		})
	}
}

func TestStandaloneEncryptedErrorAuthentication(t *testing.T) {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	session, err := e2ee.NewEHBPSession(private.PublicKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	// Request ciphertext has valid framing but cannot authenticate as a response.
	resp := &http.Response{StatusCode: http.StatusUnprocessableEntity, Header: http.Header{
		"Content-Type": {"application/problem+json"}, "Ehbp-Response-Nonce": {strings.Repeat("00", 32)},
	}, Body: io.NopCloser(session.EncryptRequest(strings.NewReader(`{"type":"urn:ietf:params:ehbp:error:key-config"}`)))}
	defer resp.Body.Close()
	rejected, err := provider.KeyRejection(resp, testProvider(t, "tinfoil_v3_cloud", "https://inference.tinfoil.sh"), "/v1/chat/completions")
	if rejected || err != nil {
		t.Fatalf("encrypted error classified as plaintext rejection: %v", err)
	}
	if err := standaloneInferenceError(resp, session, ""); !errors.Is(err, e2ee.ErrDecryptionFailed) {
		t.Fatalf("authentication failure=%v", err)
	}
}
