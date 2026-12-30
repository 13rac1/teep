package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/13rac1/teep/internal/tlsct"
)

// chatCompletionsEndpoint is the canonical endpoint type for chat completions testing.
// Actual provider paths: /v1/chat/completions (NearCloud) or /api/v1/chat/completions (Venice).
const chatCompletionsEndpoint = e2ee.EndpointChat

// e2eeRecorderKey is the context key of the transport wrapper that tests
// attach for an isolated E2EE test client.
type e2eeRecorderKey struct{}

// e2eeTestClient returns the client of a live E2EE test request.
func e2eeTestClient(ctx context.Context) *http.Client {
	// A canceled HTTP/2 stream can still hold its connection when Do returns.
	client := tlsct.NewProbeClient(ctx, 60*time.Second)
	if wrap, ok := ctx.Value(e2eeRecorderKey{}).(func(http.RoundTripper) http.RoundTripper); ok && wrap != nil {
		client.Transport = wrap(client.Transport)
	}
	return client
}

// aciv2ProbeMaxTokens is the max_tokens of an E2EE v2 test request.
const aciv2ProbeMaxTokens = 64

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
		verified := &attestation.VerificationReport{ACI: &attestation.ACIReportState{KeysetDigest: raw.ACIWorkloadKeysetDigest}}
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
	contentTypes := resp.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		return fmt.Errorf("E2EE v2 response must carry one Content-Type header, got %d", len(contentTypes))
	}
	if mediaType, _, err := mime.ParseMediaType(contentTypes[0]); err != nil || mediaType != "text/event-stream" {
		return fmt.Errorf("E2EE v2 response Content-Type %q is not text/event-stream", tlsct.MediaTypeForLog(contentTypes[0]))
	}
	return nil
}

// readACIv2Stream reads and decrypts an E2EE v2 event stream that passed
// checkACIv2Response.
func readACIv2Stream(resp *http.Response, session *e2ee.ACIv2Session) *attestation.E2EETestResult {
	if err := session.CheckResponseHeaders(resp.Header); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}
	chunks := 0
	seenDone, err := e2ee.ScanSSE(resp.Body, -1, session, func(_, data string, isData bool) error {
		if !isData {
			return nil
		}
		chunks++
		if _, err := e2ee.DecryptSSEChunk(data, session, chatCompletionsEndpoint); err != nil {
			return fmt.Errorf("SSE chunk %d: %w", chunks, err)
		}
		return nil
	})
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("read SSE stream after %d chunks (%d fields decrypted): %w", chunks, session.DecryptedFields(), err)}
	}
	if err := e2ee.CheckSSEEndMarker(session, chatCompletionsEndpoint, seenDone); err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}
	if session.DecryptedFields() == 0 {
		return &attestation.E2EETestResult{Attempted: true, Err: fmt.Errorf("no encrypted content fields received in %d chunks", chunks)}
	}
	suite := "E2EE v2 secp256k1"
	if session.IsV21() {
		suite = "E2EE v2.1 X25519"
	}
	return &attestation.E2EETestResult{
		Attempted: true,
		Detail:    fmt.Sprintf("%s: %d encrypted fields decrypted across %d chunks", suite, session.DecryptedFields(), chunks),
	}
}

// verifyChutesProbe validates a Chutes E2EE SSE response, which uses
// Chutes-specific envelope events (e2e_init, e2e, e2e_error, usage) instead of
// the per-field encryption used by other providers.
func verifyChutesProbe(resp *http.Response, session *e2ee.ChutesSession, apiKey string, logger *slog.Logger) *attestation.E2EETestResult {
	if resp.StatusCode != http.StatusOK {
		return &attestation.E2EETestResult{
			Attempted: true,
			Err:       fmt.Errorf("HTTP %d", resp.StatusCode),
		}
	}

	extraHeaderNames, omittedHeaderNames := nonStandardResponseHeaderNames(resp.Header)

	var streamKey []byte
	defer func() { clear(streamKey) }()
	var unknownFields sseFieldDiagnostics
	defer func() {
		unknownFields.warn(logger, "unexpected JSON fields", "e2ee SSE event")
	}()
	decryptedChunks := 0
	usageEvents := 0

	decode := func(data string) ([]byte, error) {
		event, unknown, err := e2ee.ParseChutesEvent(data)
		if err != nil {
			return nil, fmt.Errorf("parse SSE event (%d bytes): %w", len(data), err)
		}
		unknownFields.add(unknown)
		switch {
		case event.Init != nil:
			clear(streamKey)
			streamKey, err = e2ee.DecryptChutesInitEvent(event.Init, session)
			if err != nil {
				return nil, err
			}
		case event.Chunk != nil:
			if streamKey == nil {
				return nil, errors.New("e2e event before e2e_init")
			}
			plaintext, err := e2ee.DecryptChutesChunkEvent(event.Chunk, streamKey)
			if err != nil {
				return nil, err
			}
			decryptedChunks++
			return plaintext, nil
		case event.ServerError != nil:
			var detail string
			if json.Unmarshal(event.ServerError, &detail) != nil {
				return nil, errors.New("invalid Chutes error event")
			}
			msg := provider.UpstreamErrorMessage([]byte(detail), apiKey, config.RedactKey(apiKey))
			if msg != "" {
				return nil, fmt.Errorf("server e2e_error: %s", msg)
			}
			return nil, errors.New("server e2e_error event")
		case event.Usage != nil:
			usageEvents++
		}
		return nil, nil
	}
	_, err := e2ee.ReadChutesStream(resp.Body, decode, func(line string) error {
		if line == "" {
			return nil
		}
		if data, ok := e2ee.SSEData(line); ok {
			line = data
		}
		if !json.Valid([]byte(line)) {
			return errors.New("decrypted Chutes line is not valid JSON")
		}
		return nil
	})
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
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

const maxResponseHeaderNames = 16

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
		if !config.IsBoundedLogMetadataToken(name) {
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

		count, checkedLogprobs, err := e2ee.CheckChatStreamEvent(data, session)
		if err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: err}
		}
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
			if choice.Logprobs != nil && !checkedLogprobs {
				unverifiedFields.add([]string{fmt.Sprintf("choices[%d].logprobs", i)})
			}
		}
		encryptedCount += count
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

// verifyEHBPStreamResponse authenticates EHBP frames and checks SSE completion.
func verifyEHBPStreamResponse(resp *http.Response, session *e2ee.EHBPSession) *attestation.E2EETestResult {
	decrypted, err := session.DecryptResponse(resp.Body, resp.Header)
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
