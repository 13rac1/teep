package e2ee

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// handleChutesInit decodes the e2e_init event and derives the stream key.
func handleChutesInit(initB64 json.RawMessage, session *ChutesSession) ([]byte, error) {
	var b64 string
	if err := json.Unmarshal(initB64, &b64); err != nil {
		return nil, fmt.Errorf("parse e2e_init string: %w", err)
	}
	streamKey, err := session.DecryptStreamInitChutes(b64)
	if err != nil {
		return nil, fmt.Errorf("derive stream key: %w", err)
	}
	return streamKey, nil
}

// handleChutesChunk decodes and decrypts a single e2e chunk.
func handleChutesChunk(encB64 json.RawMessage, streamKey []byte) ([]byte, error) {
	var b64 string
	if err := json.Unmarshal(encB64, &b64); err != nil {
		return nil, fmt.Errorf("parse e2e chunk string: %w", err)
	}
	encrypted, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode e2e chunk: %w", err)
	}
	plaintext, err := DecryptStreamChunkChutes(encrypted, streamKey)
	if err != nil {
		return nil, fmt.Errorf("decrypt chunk: %w", err)
	}
	return plaintext, nil
}

// RelayStreamChutes reads a Chutes E2EE SSE stream (e2e_init + e2e events),
// decrypts each chunk using the stream key derived from the e2e_init KEM
// ciphertext, and writes standard OpenAI-format SSE to w. Returns token
// throughput stats and a non-nil error: ErrDecryptionFailed on decryption
// failure, ErrRelayFailed on other terminal failures.
//
// Decryption errors that occur before response headers are written do NOT
// write an HTTP error response, allowing callers to retry with a different
// instance. log receives the relay's diagnostics; it must not be nil.
func RelayStreamChutes(ctx context.Context, log *slog.Logger, w http.ResponseWriter, body io.Reader, session *ChutesSession) (StreamStats, error) {
	return relayStreamChutes(ctx, log, w, body, session, handleChutesInit)
}

// relayStreamChutes is the unexported implementation of RelayStreamChutes;
// initKey is injected for unit-test stream-key zeroing checks.
func relayStreamChutes(
	ctx context.Context,
	log *slog.Logger,
	w http.ResponseWriter,
	body io.Reader,
	session *ChutesSession,
	initKey func(json.RawMessage, *ChutesSession) ([]byte, error),
) (StreamStats, error) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return StreamStats{}, fmt.Errorf("%w: streaming not supported", ErrRelayFailed)
	}

	scanner, cleanup := NewSSEScanner(body)
	defer cleanup()

	var streamKey []byte
	defer func() { clear(streamKey) }()
	var stats StreamStats
	var firstChunk time.Time
	headerWritten := false

	for scanner.Scan() {
		line := scanner.Text()

		data, isData := SSEData(line)
		if !isData {
			continue
		}
		if data == "[DONE]" {
			stats.EndMarkerSeen = true
			if headerWritten {
				fmt.Fprintf(w, "data: [DONE]\n\n")
				flusher.Flush()
			}
			return stats, nil
		}

		// Chutes SSE events are JSON objects with "e2e_init", "e2e", "usage",
		// or "e2e_error" keys in the data field.
		var event map[string]json.RawMessage
		if err := json.Unmarshal([]byte(data), &event); err != nil {
			log.ErrorContext(ctx, "chutes stream: parse event JSON", "err", err, "data_len", len(data))
			if headerWritten {
				WriteSSEError(w, flusher, "chutes stream: unparseable event")
			}
			return stats, fmt.Errorf("%w: parse event: %w", ErrDecryptionFailed, err)
		}

		if initB64, ok := event["e2e_init"]; ok {
			clear(streamKey)
			var err error
			streamKey, err = initKey(initB64, session)
			if err != nil {
				log.ErrorContext(ctx, "chutes stream: init failed", "err", err)
				return stats, fmt.Errorf("%w: init: %w", ErrDecryptionFailed, err)
			}
		} else if encB64, ok := event["e2e"]; ok {
			if streamKey == nil {
				log.ErrorContext(ctx, "chutes stream: e2e event before e2e_init")
				return stats, fmt.Errorf("%w: e2e event before e2e_init", ErrDecryptionFailed)
			}
			plaintext, err := handleChutesChunk(encB64, streamKey)
			if err != nil {
				log.ErrorContext(ctx, "chutes stream: chunk failed", "err", err)
				if headerWritten {
					WriteSSEError(w, flusher, "chutes stream decryption failed")
				}
				return stats, fmt.Errorf("%w: chunk: %w", ErrDecryptionFailed, err)
			}

			if !headerWritten {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				w.Header().Set("X-Accel-Buffering", "no")
				w.WriteHeader(http.StatusOK)
				headerWritten = true
			}

			now := time.Now()
			if firstChunk.IsZero() {
				firstChunk = now
			}
			stats.Chunks++
			stats.LastChunkAt = now
			stats.Duration = now.Sub(firstChunk)
			notifyChunk(ctx, len(plaintext))

			w.Write(plaintext)
			flusher.Flush()
		} else if usageRaw, ok := event["usage"]; ok {
			// Parse completion_tokens from usage event.
			var u struct {
				CompletionTokens int `json:"completion_tokens"`
			}
			if json.Unmarshal(usageRaw, &u) == nil && u.CompletionTokens > 0 {
				stats.Tokens = u.CompletionTokens
			}
		} else if errMsg, ok := event["e2e_error"]; ok {
			// The e2e_error value is an upstream error message, which is
			// inference content: log only its length.
			log.ErrorContext(ctx, "chutes stream: server-side E2E error", "error_bytes", len(errMsg))
			if headerWritten {
				WriteSSEError(w, flusher, "chutes server-side E2E error")
			}
			return stats, fmt.Errorf("%w: server-side E2E error", ErrDecryptionFailed)
		}
	}
	if err := scanner.Err(); err != nil {
		return stats, fmt.Errorf("%w: %w", ErrRelayFailed, err)
	}
	return stats, nil
}

// RelayNonStreamChutes reads a Chutes non-streaming E2EE response blob,
// decrypts it, and writes the plaintext JSON to the client.
// Wire format: mlkem_ct(1088) + nonce(12) + ciphertext + tag(16).
// Returns a non-nil error wrapping ErrDecryptionFailed on decryption failure.
// Decryption errors do NOT write an HTTP error response, allowing callers
// to retry with a different instance.
func RelayNonStreamChutes(ctx context.Context, w http.ResponseWriter, body io.Reader, session *ChutesSession) (StreamStats, error) {
	const maxChutesBlobBytes = 10 << 20
	blob, err := io.ReadAll(io.LimitReader(body, maxChutesBlobBytes+1))
	if err != nil {
		slog.ErrorContext(ctx, "chutes E2EE non-stream read failed", "err", err)
		http.Error(w, "response read failed", http.StatusBadGateway)
		return StreamStats{}, fmt.Errorf("%w: read response blob: %w", ErrRelayFailed, err)
	}
	if len(blob) > maxChutesBlobBytes {
		slog.ErrorContext(ctx, "chutes E2EE non-stream response exceeds limit", "max_bytes", maxChutesBlobBytes)
		http.Error(w, "response too large", http.StatusBadGateway)
		return StreamStats{}, fmt.Errorf("%w: response blob exceeds %d bytes", ErrRelayFailed, maxChutesBlobBytes)
	}
	result, err := session.DecryptResponseBlobChutes(blob)
	if err != nil {
		slog.ErrorContext(ctx, "chutes E2EE non-stream decryption failed", "err", err)
		return StreamStats{}, fmt.Errorf("%w: %w", ErrDecryptionFailed, err)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(result)
	return StreamStats{}, nil
}
