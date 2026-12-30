package e2ee

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// DecryptChutesInitEvent decodes the e2e_init event and derives the stream key.
func DecryptChutesInitEvent(initB64 json.RawMessage, session *ChutesSession) ([]byte, error) {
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

// DecryptChutesChunkEvent decodes and decrypts a single e2e chunk.
func DecryptChutesChunkEvent(encB64 json.RawMessage, streamKey []byte) ([]byte, error) {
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
		return nil, fmt.Errorf("decrypt e2e chunk: %w", err)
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
	return relayStreamChutes(ctx, log, w, body, session, DecryptChutesInitEvent)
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
	sw, err := newSSEStreamWriter(w)
	if err != nil {
		return StreamStats{}, err
	}

	var streamKey []byte
	defer func() { clear(streamKey) }()
	var stats StreamStats
	var firstChunk time.Time

	decode := func(data string) ([]byte, error) {
		event, unknown, err := ParseChutesEvent(data)
		if err != nil {
			log.ErrorContext(ctx, "chutes stream: parse event JSON", "err", err, "data_len", len(data))
			if errors.Is(err, errChutesUsageSchema) {
				return nil, err
			}
			failure := fmt.Errorf("%w: parse event: %w", ErrDecryptionFailed, err)
			return nil, failure
		}

		if len(unknown) > 0 {
			log.DebugContext(ctx, "Chutes stream extension fields", "count", len(unknown))
		}
		if initB64 := event.Init; initB64 != nil {
			clear(streamKey)
			streamKey, err = initKey(initB64, session)
			if err != nil {
				log.ErrorContext(ctx, "chutes stream: init failed", "err", err)
				return nil, fmt.Errorf("%w: init: %w", ErrDecryptionFailed, err)
			}
		} else if encB64 := event.Chunk; encB64 != nil {
			if streamKey == nil {
				log.ErrorContext(ctx, "chutes stream: e2e event before e2e_init")
				return nil, fmt.Errorf("%w: e2e event before e2e_init", ErrDecryptionFailed)
			}
			plaintext, err := DecryptChutesChunkEvent(encB64, streamKey)
			if err != nil {
				log.ErrorContext(ctx, "chutes stream: chunk failed", "err", err)
				failure := fmt.Errorf("%w: chunk: %w", ErrDecryptionFailed, err)
				return nil, failure
			}

			now := time.Now()
			if firstChunk.IsZero() {
				firstChunk = now
			}
			stats.Chunks++
			stats.LastChunkAt = now
			stats.Duration = now.Sub(firstChunk)
			notifyChunk(ctx, len(plaintext))

			return plaintext, nil
		} else if event.Usage != nil {
			if event.Tokens > 0 {
				stats.Tokens = event.Tokens
			}
		} else if errMsg := event.ServerError; errMsg != nil {
			// The e2e_error value is an upstream error message, which is
			// inference content: log only its length.
			log.ErrorContext(ctx, "chutes stream: server-side E2E error", "error_bytes", len(errMsg))
			failure := fmt.Errorf("%w: server-side E2E error", ErrDecryptionFailed)
			return nil, failure
		}
		return nil, nil
	}
	openEvent := false
	seen, err := ReadChutesStream(body, decode, func(line string) error {
		if !sw.headerWritten {
			if line == "" {
				return nil
			}
			sw.writeHeaders()
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
			return errors.New("write Chutes stream")
		}
		openEvent = line != ""
		if !openEvent {
			sw.flusher.Flush()
		}
		return nil
	})
	stats.EndMarkerSeen = seen
	if err == nil && streamKey == nil {
		err = errors.New("chutes stream ended without e2e_init")
	}
	// A generated marker or error must start a separate SSE event.
	if openEvent && err == nil {
		if _, writeErr := fmt.Fprintln(w); writeErr != nil {
			err = errors.New("write Chutes separator")
		}
	}
	if err != nil {
		if !errors.Is(err, ErrDecryptionFailed) {
			err = fmt.Errorf("%w: %w", ErrRelayFailed, err)
			if !sw.headerWritten {
				return stats, &relayError{err, http.StatusBadGateway, "Chutes stream failed"}
			}
		}
		if sw.headerWritten {
			return stats, &relayError{err, 0, "Chutes stream failed"}
		}
		return stats, err
	}
	if seen && stats.Chunks > 0 {
		sw.writeHeaders()
		if err := sw.writeDone(); err != nil {
			return stats, fmt.Errorf("%w: write Chutes end marker", ErrRelayFailed)
		}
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
		return StreamStats{}, &relayError{fmt.Errorf("%w: read response blob: %w", ErrRelayFailed, err), http.StatusBadGateway, "response read failed"}
	}
	if len(blob) > maxChutesBlobBytes {
		slog.ErrorContext(ctx, "chutes E2EE non-stream response exceeds limit", "max_bytes", maxChutesBlobBytes)
		return StreamStats{}, &relayError{fmt.Errorf("%w: response blob exceeds %d bytes", ErrRelayFailed, maxChutesBlobBytes), http.StatusBadGateway, "response too large"}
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
