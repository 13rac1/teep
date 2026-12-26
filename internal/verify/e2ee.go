package verify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/tlsct"
)

// chatCompletionsEndpoint is the canonical endpoint type for chat completions testing.
// Actual provider paths: /v1/chat/completions (NearCloud) or /api/v1/chat/completions (Venice).
const chatCompletionsEndpoint = e2ee.EndpointChat

// e2eeRecorderKey is the context key of the transport wrapper that a
// capturing run attaches for its live E2EE test exchange.
type e2eeRecorderKey struct{}

// withE2EERecorder returns ctx with a wrapper for the transport of the live
// E2EE test client. A capturing run uses it to record the exchange: the
// response headers, the raw response bytes and the request body. Request
// headers, and with them the API key, are not recorded.
func withE2EERecorder(ctx context.Context, wrap func(http.RoundTripper) http.RoundTripper) context.Context {
	return context.WithValue(ctx, e2eeRecorderKey{}, wrap)
}

// e2eeTestClient returns the client of a live E2EE test request, with the
// recording transport of ctx when the run captures.
func e2eeTestClient(ctx context.Context) *http.Client {
	client := tlsct.NewHTTPClient(60 * time.Second)
	if wrap, ok := ctx.Value(e2eeRecorderKey{}).(func(http.RoundTripper) http.RoundTripper); ok && wrap != nil {
		client.Transport = wrap(client.Transport)
	}
	return client
}

// testE2EE runs a live E2EE test inference if the provider is E2EE-capable.
// Returns nil if the provider doesn't support E2EE, signalling callers to skip.
// Returns a result with NoAPIKey=true if the API key is missing, or with Err
// set on any failure.
func testE2EE(ctx context.Context, raw *attestation.RawAttestation, prov *provider.Provider, cp *config.Provider, model string, offline bool) *attestation.E2EETestResult {
	if raw.SigningKey == "" {
		return nil // e2ee_capable will fail; no point testing
	}
	if offline {
		return &attestation.E2EETestResult{Detail: "offline mode; E2EE test skipped"}
	}
	envVar, _ := ProviderEnvVar(prov.Name)
	if cp.APIKey == "" {
		return &attestation.E2EETestResult{NoAPIKey: true, APIKeyEnv: envVar}
	}

	switch prov.E2EETest {
	case provider.E2EETestVenice:
		return testE2EEVenice(ctx, raw, cp, prov.ChatPath, model)
	case provider.E2EETestChutes:
		return testE2EEChutes(ctx, raw, cp, prov.ChatPath, model)
	case provider.E2EETestACIv2:
		return testE2EEACIv2(ctx, raw, cp, prov.ChatPath, model)
	default:
		return nil
	}
}

// aciv2ProbeMaxTokens is the max_tokens of an E2EE v2 test request.
const aciv2ProbeMaxTokens = 64

// testE2EEACIv2 tests E2EE v2 of the private-ai-gateway (secp256k1 suite)
// with the production encryptor. A response that is not an ACI/1
// attestation fails: E2EE v2 encrypts only to the gateway key.
func testE2EEACIv2(ctx context.Context, raw *attestation.RawAttestation, cp *config.Provider, chatPath, model string) *attestation.E2EETestResult {
	// max_tokens bounds the run time of a reasoning model inside the client
	// timeout.
	body, err := json.Marshal(map[string]any{
		"model":      model,
		"messages":   []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":     true,
		"max_tokens": aciv2ProbeMaxTokens,
	})
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("marshal body: %w", err)}
	}
	encrypted, err := aci.NewE2EE().EncryptRequest(body, raw, chatCompletionsEndpoint)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("encrypt: %w", err)}
	}
	session, ok := encrypted.Session.(*e2ee.ACIv2Session)
	if !ok {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("encrypt: no E2EE v2 session")}
	}
	defer session.Zero()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cp.BaseURL+chatPath, bytes.NewReader(encrypted.Body))
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("build request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	for name, value := range session.Headers() {
		req.Header.Set(name, value)
	}
	req.Header.Set("Authorization", "Bearer "+cp.APIKey)
	tlsct.SetUserAgent(req)

	client := e2eeTestClient(ctx)
	resp, err := client.Do(req)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("HTTP request: %w", err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}()
	return verifyACIv2StreamResponse(resp, session, raw)
}

// verifyACIv2StreamResponse decrypts every chunk of an E2EE v2 SSE response
// with the relay's chunk decryption. Any unencrypted or undecryptable content
// field, a missing [DONE] or a response without an encrypted field fails.
func verifyACIv2StreamResponse(resp *http.Response, session *e2ee.ACIv2Session, raw *attestation.RawAttestation) *attestation.E2EETestResult {
	if err := checkACIv2Response(resp, raw); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}
	return readACIv2Stream(resp, session)
}

// checkACIv2Response checks an E2EE v2 response before its body is read:
// HTTP 200, the verified keyset digest, and an event stream.
func checkACIv2Response(resp *http.Response, raw *attestation.RawAttestation) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if raw.ACICanonicalReport {
		verified := &attestation.VerificationReport{ACIKeysetDigest: raw.ACIWorkloadKeysetDigest}
		differs, err := attestation.CheckServedKeysetDigest(resp.Header, verified)
		if err != nil {
			return err
		}
		if differs {
			// ACI/1 §5.2 lets the gateway finish a response in flight
			// under the new keyset. Its receipt is signed under keys that
			// teep has not verified, so the response is not authenticated.
			return errors.New("the response served another keyset digest; its receipt is signed under a keyset that teep has not verified")
		}
	}
	// teep sends stream=true; any other response type is not the answer to
	// the encrypted request.
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mediaType != "text/event-stream" {
		return fmt.Errorf("E2EE v2 response Content-Type %q is not text/event-stream", tlsct.MediaTypeForLog(resp.Header.Get("Content-Type")))
	}
	return nil
}

// readACIv2Stream reads and decrypts an E2EE v2 event stream that passed
// checkACIv2Response.
func readACIv2Stream(resp *http.Response, session *e2ee.ACIv2Session) *attestation.E2EETestResult {
	scanner, cleanup := e2ee.NewSSEScanner(resp.Body)
	defer cleanup()
	chunks := 0
	seenDone := false
	for scanner.Scan() {
		line := scanner.Text()
		if err := e2ee.CheckSSEEvent(line); err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: err}
		}
		data, isData := e2ee.SSEData(line)
		if !isData {
			continue
		}
		if data == "[DONE]" {
			if err := e2ee.FinishSSE(scanner); err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("SSE completion: %w", err)}
			}
			seenDone = true
			break
		}
		chunks++
		if _, err := e2ee.DecryptSSEChunk(data, session, chatCompletionsEndpoint); err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("SSE chunk %d: %w", chunks, err)}
		}
	}
	if err := scanner.Err(); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("read SSE stream after %d chunks (%d fields decrypted): %w", chunks, session.DecryptedFields(), err)}
	}
	if err := e2ee.CheckSSEEndMarker(session, chatCompletionsEndpoint, seenDone); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}
	if session.DecryptedFields() == 0 {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("no encrypted content fields received in %d chunks", chunks)}
	}
	return &attestation.E2EETestResult{
		Attempted: true,
		Detail:    fmt.Sprintf("E2EE v2 secp256k1: %d encrypted fields decrypted across %d chunks", session.DecryptedFields(), chunks),
	}
}

// testE2EEVenice tests Venice E2EE (secp256k1 ECDH + AES-256-GCM).
func testE2EEVenice(ctx context.Context, raw *attestation.RawAttestation, cp *config.Provider, chatPath, model string) *attestation.E2EETestResult {
	session, err := e2ee.NewVeniceSession()
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("create session: %w", err)}
	}
	defer session.Zero()

	if err := session.SetModelKey(raw.SigningKey); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("set model key: %w", err)}
	}

	ct, err := e2ee.EncryptVenice([]byte("Say hello"), session.ModelPubKey())
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("encrypt: %w", err)}
	}

	body, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": ct}},
		"stream":   true,
	})
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("marshal body: %w", err)}
	}

	chatURL := cp.BaseURL + chatPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL, bytes.NewReader(body))
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("build request: %w", err)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Venice-Tee-Client-Pub-Key", session.ClientPubKeyHex())
	req.Header.Set("X-Venice-Tee-Model-Pub-Key", raw.SigningKey)
	req.Header.Set("X-Venice-Tee-Signing-Algo", "ecdsa")
	req.Header.Set("Authorization", "Bearer "+cp.APIKey)
	req.Header.Set("Connection", "close")
	tlsct.SetUserAgent(req)

	return doE2EEStreamTest(req, session, "venice")
}

// testE2EENearCloud tests NearCloud E2EE (Ed25519/XChaCha20-Poly1305) via
// direct HTTPS request with E2EE headers.
// testE2EEChutes tests Chutes E2EE (ML-KEM-768 + ChaCha20-Poly1305) via
// direct HTTPS request to the /e2e/invoke endpoint.
func testE2EEChutes(ctx context.Context, raw *attestation.RawAttestation, cp *config.Provider, chatPath, model string) *attestation.E2EETestResult {
	if raw.InstanceID == "" {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("chutes E2EE: instance_id absent from attestation")}
	}
	if raw.E2ENonce == "" {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("chutes E2EE: e2e_nonce absent from attestation")}
	}

	// Use the resolved chute UUID for the X-Chute-Id header.
	// FetchAttestation resolves model names to UUIDs and stores the
	// result in raw.ChuteID.
	chuteID := raw.ChuteID
	if chuteID == "" {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("chutes E2EE: chute_id absent from attestation")}
	}

	body, err := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": "Say hello"}},
		"stream":   true,
	})
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("marshal body: %w", err)}
	}

	encPayload, session, err := e2ee.EncryptChatRequestChutes(body, raw.SigningKey)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("encrypt: %w", err)}
	}
	defer session.Zero()

	baseURL := cp.BaseURL
	if baseURL == "" {
		baseURL = "https://api.chutes.ai"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/e2e/invoke", bytes.NewReader(encPayload))
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("build request: %w", err)}
	}
	req.Header.Set("Authorization", "Bearer "+cp.APIKey)
	req.Header.Set("X-Chute-Id", chuteID)
	req.Header.Set("X-Instance-Id", raw.InstanceID)
	req.Header["X-E2E-Nonce"] = []string{raw.E2ENonce}
	req.Header["X-E2E-Stream"] = []string{"true"}
	req.Header["X-E2E-Path"] = []string{chatPath}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Connection", "close")
	tlsct.SetUserAgent(req)

	return doE2EEChutesStreamTest(req, session, cp.APIKey)
}

// doE2EEChutesStreamTest sends an encrypted Chutes E2EE request and validates
// the SSE response, which uses Chutes-specific envelope events (e2e_init,
// e2e, e2e_error, usage) instead of the per-field encryption used by other
// providers.
func doE2EEChutesStreamTest(req *http.Request, session *e2ee.ChutesSession, apiKey string) *attestation.E2EETestResult {
	return doE2EEChutesStreamTestWithLogger(req, session, apiKey, slog.Default())
}

func doE2EEChutesStreamTestWithLogger(req *http.Request, session *e2ee.ChutesSession, apiKey string, logger *slog.Logger) *attestation.E2EETestResult {
	client := e2eeTestClient(req.Context())
	resp, err := client.Do(req)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("HTTP request: %w", err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return &attestation.E2EETestResult{
			Attempted: true,
			Err:       fmt.Errorf("HTTP %d", resp.StatusCode),
		}
	}

	extraHeaderNames, omittedHeaderNames := nonStandardResponseHeaderNames(resp.Header)

	scanner, cleanup := e2ee.NewSSEScanner(resp.Body)
	defer cleanup()

	var streamKey []byte
	defer func() { clear(streamKey) }()
	var unknownFields, missingFields sseFieldDiagnostics
	defer func() {
		unknownFields.warn(logger, "unexpected JSON fields", "e2ee SSE event")
		missingFields.warn(logger, "missing JSON fields", "e2ee SSE event")
	}()
	decryptedChunks := 0
	usageEvents := 0

	for scanner.Scan() {
		line := scanner.Text()
		data, isData := e2ee.SSEData(line)
		if !isData {
			continue
		}
		if data == "[DONE]" {
			break
		}

		var event struct {
			E2EInit  *string `json:"e2e_init,omitempty"`
			E2E      *string `json:"e2e,omitempty"`
			E2EError *string `json:"e2e_error,omitempty"`
			Usage    any     `json:"usage,omitempty"`
		}
		unknown, missing, err := jsonstrict.Unmarshal([]byte(data), &event)
		if err != nil {
			return &attestation.E2EETestResult{
				Attempted: true,
				Err:       fmt.Errorf("parse SSE event (%d bytes): %w", len(data), err),
			}
		}
		unknownFields.add(unknown)
		missingFields.add(missing)

		switch {
		case event.E2EInit != nil:
			clear(streamKey)
			streamKey, err = session.DecryptStreamInitChutes(*event.E2EInit)
			if err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("derive stream key: %w", err)}
			}
		case event.E2E != nil:
			if streamKey == nil {
				return &attestation.E2EETestResult{Attempted: true, Err: errors.New("e2e event before e2e_init")}
			}
			encrypted, err := base64.StdEncoding.DecodeString(*event.E2E)
			if err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("decode e2e chunk: %w", err)}
			}
			plaintext, err := e2ee.DecryptStreamChunkChutes(encrypted, streamKey)
			if err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("decrypt e2e chunk %d: %w", decryptedChunks+1, err)}
			}
			// The Chutes server encrypts full SSE lines including
			// "data: " prefix and trailing newlines. Strip these
			// before validating the JSON payload.
			chunk := bytes.TrimSpace(plaintext)
			chunk = bytes.TrimPrefix(chunk, []byte("data: "))
			// Empty chunks (inter-event newlines) and the [DONE]
			// sentinel are valid decrypted content, not JSON.
			if len(chunk) == 0 || string(chunk) == "[DONE]" {
				decryptedChunks++
				continue
			}
			if !json.Valid(chunk) {
				return &attestation.E2EETestResult{
					Attempted: true,
					Err:       fmt.Errorf("decrypted chunk %d (%d bytes) is not valid JSON", decryptedChunks+1, len(plaintext)),
				}
			}
			decryptedChunks++
		case event.E2EError != nil:
			msg := provider.UpstreamErrorMessage([]byte(*event.E2EError), apiKey, config.RedactKey(apiKey))
			if msg != "" {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("server e2e_error: %s", msg)}
			}
			return &attestation.E2EETestResult{Attempted: true, Err: errors.New("server e2e_error event")}
		case event.Usage != nil:
			usageEvents++
		}
	}
	if err := scanner.Err(); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("read SSE stream: %w", err)}
	}

	if streamKey == nil {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("no e2e_init event received")}
	}
	if decryptedChunks == 0 {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("no encrypted chunks received")}
	}

	detail := fmt.Sprintf("E2EE chutes ML-KEM-768: %d encrypted chunks decrypted", decryptedChunks)
	if usageEvents > 0 {
		detail += fmt.Sprintf("; %d cleartext usage events (expected)", usageEvents)
	}
	if len(extraHeaderNames) > 0 || omittedHeaderNames > 0 {
		detail += formatExtraHeaderNames(extraHeaderNames, omittedHeaderNames)
	}
	return &attestation.E2EETestResult{Attempted: true, Detail: detail}
}

const (
	maxResponseHeaderNameBytes = 128
	maxResponseHeaderNames     = 16
)

// nonStandardResponseHeaderNames returns sorted, bounded, printable non-space
// ASCII names of non-standard HTTP response headers (never header values) plus
// the count of extra or malformed names omitted beyond the bounds.
func nonStandardResponseHeaderNames(h http.Header) (names []string, omitted int) {
	var valid []string
	for name := range h {
		switch strings.ToLower(name) {
		case "content-type", "content-length", "cache-control", "date", "server",
			"transfer-encoding", "connection", "keep-alive",
			"x-request-id", "x-trace-id",
			"access-control-allow-origin", "access-control-allow-headers",
			"access-control-allow-methods", "access-control-max-age",
			"access-control-expose-headers",
			"vary", "strict-transport-security", "x-content-type-options":
			continue
		}
		if !isBoundedHeaderNameToken(name) {
			omitted++
			continue
		}
		valid = append(valid, name)
	}
	sort.Strings(valid)
	if len(valid) > maxResponseHeaderNames {
		omitted += len(valid) - maxResponseHeaderNames
		valid = valid[:maxResponseHeaderNames]
	}
	return valid, omitted
}

func isBoundedHeaderNameToken(s string) bool {
	if s == "" || len(s) > maxResponseHeaderNameBytes {
		return false
	}
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func formatExtraHeaderNames(names []string, omitted int) string {
	switch {
	case len(names) > 0 && omitted > 0:
		return fmt.Sprintf("; non-standard response header names: %s (+%d more)", strings.Join(names, ", "), omitted)
	case len(names) > 0:
		return "; non-standard response header names: " + strings.Join(names, ", ")
	default:
		return fmt.Sprintf("; %d omitted non-standard response header names", omitted)
	}
}

// doE2EEStreamTest sends an E2EE chat completions request and validates
// that the SSE response contains properly encrypted content fields.
func doE2EEStreamTest(req *http.Request, session e2ee.Decryptor, version string) *attestation.E2EETestResult {
	client := e2eeTestClient(req.Context())
	resp, err := client.Do(req)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("HTTP request: %w", err)}
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
	}()

	return verifyE2EEStreamResponse(resp, session, version, slog.Default())
}

type e2eeSSEChunk struct {
	ID                string `json:"id"`
	Object            string `json:"object"`
	Created           int64  `json:"created"`
	Model             string `json:"model"`
	SystemFingerprint string `json:"system_fingerprint,omitempty"`
	ServiceTier       any    `json:"service_tier,omitempty"`
	KVTransferParams  any    `json:"kv_transfer_params,omitempty"`
	PromptLogprobs    any    `json:"prompt_logprobs,omitempty"`
	PromptText        any    `json:"prompt_text,omitempty"`
	PromptTokenIDs    any    `json:"prompt_token_ids,omitempty"`
	Choices           []struct {
		Index          int `json:"index"`
		Delta          any `json:"delta,omitempty"`
		FinishReason   any `json:"finish_reason,omitempty"`
		Logprobs       any `json:"logprobs,omitempty"`
		StopReason     any `json:"stop_reason,omitempty"`
		TokenIDs       any `json:"token_ids,omitempty"`
		WeightVersions any `json:"weight_versions,omitempty"`
		MatchedStop    any `json:"matched_stop,omitempty"`
	} `json:"choices,omitempty"`
	Error json.RawMessage `json:"error,omitempty"`
	Usage any             `json:"usage,omitempty"`
}

type sseFieldDiagnostics struct {
	paths     map[string]struct{}
	truncated bool
}

func (d *sseFieldDiagnostics) add(fields []string) {
	const maxPaths = 64
	const maxPathBytes = 256
	for _, field := range fields {
		if _, seen := d.paths[field]; seen {
			continue
		}
		if len(d.paths) == maxPaths || len(field) > maxPathBytes {
			d.truncated = true
			continue
		}
		if d.paths == nil {
			d.paths = make(map[string]struct{})
		}
		d.paths[field] = struct{}{}
	}
}

func (d *sseFieldDiagnostics) warn(logger *slog.Logger, msg, label string) {
	if len(d.paths) == 0 && !d.truncated {
		return
	}
	fields := make([]string, 0, len(d.paths))
	for field := range d.paths {
		fields = append(fields, field)
	}
	sort.Strings(fields)
	logger.Warn(msg, "fields", fields, "truncated", d.truncated, "label", label)
}

func verifyE2EEStreamResponse(resp *http.Response, session e2ee.Decryptor, version string, logger *slog.Logger) *attestation.E2EETestResult {
	if resp.StatusCode != http.StatusOK {
		return &attestation.E2EETestResult{
			Attempted: true,
			Err:       fmt.Errorf("HTTP %d", resp.StatusCode),
		}
	}

	scanner, cleanup := e2ee.NewSSEScanner(resp.Body)
	defer cleanup()
	encryptedCount := 0
	chunkCount := 0
	seenDone := false
	var unknownFields, missingFields, unverifiedFields sseFieldDiagnostics
	defer func() {
		unknownFields.warn(logger, "unexpected JSON fields", "e2ee SSE chunk")
		missingFields.warn(logger, "missing JSON fields", "e2ee SSE chunk")
		unverifiedFields.warn(logger, "SSE probe did not verify encryption of response fields", "e2ee SSE chunk")
	}()

	for scanner.Scan() {
		line := scanner.Text()
		if err := e2ee.CheckSSEEvent(line); err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: err}
		}
		data, isData := e2ee.SSEData(line)
		if !isData {
			continue
		}
		if data == "[DONE]" {
			if err := e2ee.FinishSSE(scanner); err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("SSE completion: %w", err)}
			}
			seenDone = true
			break
		}
		chunkCount++

		var chunk e2eeSSEChunk
		unknown, missing, err := jsonstrict.Unmarshal([]byte(data), &chunk)
		if err != nil {
			return &attestation.E2EETestResult{
				Attempted: true,
				Err:       fmt.Errorf("parse SSE chunk %d: %w", chunkCount, err),
			}
		}
		unknownFields.add(unknown)
		missingFields.add(missing)
		for i, choice := range chunk.Choices {
			if choice.Logprobs != nil {
				unverifiedFields.add([]string{fmt.Sprintf("choices[%d].logprobs", i)})
			}
		}
		if len(chunk.Error) != 0 {
			return &attestation.E2EETestResult{Attempted: true, Err: errors.New("upstream SSE error event")}
		}
		if len(chunk.Choices) == 0 {
			continue
		}

		delta := chunk.Choices[0].Delta
		if delta == nil {
			continue
		}
		fields, ok := delta.(map[string]any)
		if !ok {
			return &attestation.E2EETestResult{
				Attempted: true,
				Err:       fmt.Errorf("delta in chunk %d is %T, expected map", chunkCount, delta),
			}
		}

		for key, val := range fields {
			c, err := verifyDeltaLeafEncryption(key, val, session)
			if err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: err}
			}
			encryptedCount += c
		}
	}
	if err := scanner.Err(); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("read SSE stream: %w", err)}
	}

	if err := e2ee.CheckSSEEndMarker(session, chatCompletionsEndpoint, seenDone); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}

	if encryptedCount == 0 {
		return &attestation.E2EETestResult{
			Attempted: true,
			Err:       fmt.Errorf("no encrypted content fields received in %d chunks", chunkCount),
		}
	}

	return &attestation.E2EETestResult{
		Attempted: true,
		Detail:    fmt.Sprintf("E2EE %s: %d encrypted fields decrypted across %d chunks", version, encryptedCount, chunkCount),
	}
}

func verifyDeltaLeafEncryption(path string, val any, session e2ee.Decryptor) (int, error) {
	requiresEncrypted := session.IsResponseFieldEncrypted(path, chatCompletionsEndpoint)
	switch v := val.(type) {
	case string:
		if v == "" {
			return 0, nil
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return 0, fmt.Errorf("field %q: marshal string: %w", path, err)
		}
		// Use shared relay helper for encrypted string validation to avoid duplication.
		_, err = e2ee.DecryptFieldOrSkip(raw, session, requiresEncrypted, path)
		if err != nil {
			return 0, err
		}
		if requiresEncrypted || session.IsEncryptedChunk(v) {
			return 1, nil
		}
		return 0, nil
	case map[string]any:
		if requiresEncrypted {
			return 0, fmt.Errorf("field %q expected encrypted string but got object", path)
		}
		total := 0
		for key, child := range v {
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			count, err := verifyDeltaLeafEncryption(childPath, child, session)
			if err != nil {
				return 0, err
			}
			total += count
		}
		return total, nil
	case []any:
		if requiresEncrypted {
			// Allow the content-parts array shape where the encrypted leaf is
			// path[].text (e.g. content[].text for multimodal messages). The relay
			// encrypts these leaves rather than the array container, so the verifier
			// must recurse into the array rather than failing when content is an array.
			if !session.IsResponseFieldEncrypted(path+"[].text", chatCompletionsEndpoint) {
				return 0, fmt.Errorf("field %q expected encrypted string but got array", path)
			}
		}
		total := 0
		pathWithArray := path + "[]"
		for _, child := range v {
			count, err := verifyDeltaLeafEncryption(pathWithArray, child, session)
			if err != nil {
				return 0, err
			}
			total += count
		}
		return total, nil
	default:
		if requiresEncrypted && v != nil {
			return 0, fmt.Errorf("field %q expected encrypted string but got %T", path, v)
		}
		return 0, nil
	}
}

// verifyEHBPStreamResponse authenticates EHBP frames and checks SSE completion.
func verifyEHBPStreamResponse(resp *http.Response, session *e2ee.EHBPSession) *attestation.E2EETestResult {
	nonceHex := resp.Header.Get("Ehbp-Response-Nonce")
	if len(nonceHex) != 64 {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("Ehbp-Response-Nonce header missing or wrong length (%d)", len(nonceHex))}
	}

	decrypted, err := session.DecryptResponse(resp.Body, nonceHex)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("EHBP decrypt response: %w", err)}
	}
	defer decrypted.Close()

	scanner, cleanup := e2ee.NewSSEScanner(decrypted)
	defer cleanup()
	chunkCount := 0

	for scanner.Scan() {
		line := scanner.Text()
		if err := e2ee.CheckSSEEvent(line); err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: err}
		}
		data, isData := e2ee.SSEData(line)
		if !isData {
			continue
		}
		if data == "[DONE]" {
			if err := e2ee.FinishSSE(scanner); err != nil {
				return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("EHBP stream completion: %w", err)}
			}
			break
		}
		chunkCount++
		var chunk struct {
			Error json.RawMessage `json:"error,omitempty"`
		}
		// Other completion metadata does not affect EHBP authentication. Only
		// the error member determines whether the provider rejected inference.
		if _, _, err := jsonstrict.Unmarshal([]byte(data), &chunk); err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("decrypted SSE chunk %d is not a JSON object", chunkCount)}
		}
		if len(chunk.Error) != 0 {
			return &attestation.E2EETestResult{Attempted: true, Err: errors.New("upstream SSE error event")}
		}
	}
	if err := scanner.Err(); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("read decrypted SSE stream: %w", err)}
	}
	if chunkCount == 0 {
		return &attestation.E2EETestResult{Attempted: true, Err: errors.New("no SSE data chunks in decrypted response")}
	}

	return &attestation.E2EETestResult{
		Attempted: true,
		Detail:    fmt.Sprintf("EHBP X25519: %d chunks decrypted", chunkCount),
	}
}
