package e2ee

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// Only the authenticated inner object may reach a consumer.
type nearEnvelope struct {
	ID          *string                    `json:"id,omitempty"`
	Object      string                     `json:"object,omitempty"`
	Created     int64                      `json:"created,omitempty"`
	Model       string                     `json:"model,omitempty"`
	ServiceTier string                     `json:"service_tier,omitempty"`
	Usage       map[string]json.RawMessage `json:"usage,omitempty"`
	Response    *string                    `json:"encrypted_response,omitempty"`
	Event       *string                    `json:"encrypted_event,omitempty"`
	Abort       *string                    `json:"encrypted_abort,omitempty"`
	End         *string                    `json:"encrypted_end,omitempty"`
}

const (
	nearReply byte = iota + 1
	nearEvent
	nearEnd
	nearAbort
)

// Authenticate an unambiguous ciphertext even if an unrelated metadata
// field is invalid. Commit the salt and sequence only for accepted events.
func (v *NearV4) decode(data []byte) ([]byte, error) {
	if v.ended || jsonstrict.ValidateUniqueFields(data) != nil {
		return nil, ErrRelayFailed
	}
	obj, err := chatObject(data)
	if err != nil {
		return nil, ErrRelayFailed
	}
	var kind byte
	var ct string
	for _, field := range []struct {
		name string
		kind byte
	}{
		{"encrypted_response", nearReply}, {"encrypted_event", nearEvent},
		{"encrypted_end", nearEnd}, {"encrypted_abort", nearAbort},
	} {
		if raw, ok := obj[field.name]; ok {
			if kind != 0 || json.Unmarshal(raw, &ct) != nil || ct == "" {
				return nil, ErrDecryptionFailed
			}
			kind = field.kind
		}
	}
	if kind == 0 || (kind == nearReply && v.stream) || (kind != nearReply && !v.stream) {
		return nil, ErrDecryptionFailed
	}
	next := *v
	payload, err := next.open(ct, kind)
	if err != nil {
		return nil, err
	}
	var e nearEnvelope
	unknown, err := jsonstrict.UnmarshalObject(data, &e, "envelope", "usage", "service_tier")
	valid := err == nil && len(unknown) == 0 && (e.ID == nil || *e.ID != "")
	if kind == nearEnd || kind == nearAbort {
		if err := next.finish(payload, kind, e.ID); err != nil {
			return nil, err
		}
		payload = nil
	} else {
		payload, err = next.chat(payload, e.ID)
		if err != nil {
			return nil, err
		}
	}
	if !valid {
		return nil, ErrRelayFailed
	}
	*v = next
	return payload, nil
}

func (v *NearV4) finish(payload []byte, kind byte, id *string) error {
	var end struct {
		Count uint64                     `json:"chunk_count"`
		Error map[string]json.RawMessage `json:"error,omitempty"`
	}
	unknown, err := jsonstrict.UnmarshalObject(payload, &end, "end")
	if err != nil || len(unknown) != 0 || end.Count != v.sequence {
		return ErrDecryptionFailed
	}
	if id != nil && *id != v.id || (kind == nearAbort) != (end.Error != nil) {
		return ErrRelayFailed
	}
	if kind == nearAbort {
		return fmt.Errorf("%w: NEAR v4 provider aborted stream", ErrRelayFailed)
	}
	if !v.choice {
		return ErrRelayFailed
	}
	v.ended = true
	return nil
}

func (v *NearV4) chat(payload []byte, outerID *string) ([]byte, error) {
	var inner struct {
		ID      *string                    `json:"id,omitempty"`
		Choices json.RawMessage            `json:"choices"`
		Usage   map[string]json.RawMessage `json:"usage,omitempty"`
		Error   json.RawMessage            `json:"error,omitempty"`
	}
	if _, err := jsonstrict.UnmarshalObject(payload, &inner, "chat", "usage"); err != nil || inner.Error != nil || (outerID != nil && (inner.ID == nil || *outerID != *inner.ID)) || (inner.ID != nil && (*inner.ID == "" || v.id != "" && *inner.ID != v.id)) {
		return nil, ErrRelayFailed
	}
	choice, present, err := singleChatChoice(inner.Choices, false)
	if err != nil {
		return nil, ErrRelayFailed
	}
	if present {
		key, other := "message", "delta"
		if v.stream {
			key, other = other, key
		}
		if _, err = chatObject(choice[key]); err != nil || choice[other] != nil || choice["text"] != nil {
			return nil, ErrRelayFailed
		}
		v.choice = true
	} else if !v.stream || inner.Usage == nil {
		return nil, ErrRelayFailed
	}
	if inner.ID != nil {
		v.id = *inner.ID
	}
	v.sequence++
	v.ended = !v.stream
	// Re-encode whitespace so a JSON newline cannot introduce an SSE field.
	var buf bytes.Buffer
	if err = json.Compact(&buf, payload); err != nil {
		return nil, ErrRelayFailed
	}
	return buf.Bytes(), nil
}

// Preserve transport error identity without exposing reader diagnostics.
type nearReadError struct{ cause error }

func (e nearReadError) Error() string   { return "NEAR v4 response read failed" }
func (e nearReadError) Unwrap() []error { return []error{ErrRelayFailed, e.cause} }

// readStream requires an authenticated end and a complete transport before
// callers publish [DONE]. A failed write stops the attempt.
func (v *NearV4) readStream(body io.Reader, consume func([]byte) error) error {
	if !v.stream || v.ended {
		return ErrDecryptionFailed
	}
	scanner, cleanup := NewSSEScanner(body)
	defer cleanup()
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || line[0] == ':' {
			continue
		}
		data, ok := SSEData(line)
		if !ok {
			return ErrRelayFailed
		}
		if data == "[DONE]" {
			if !v.ended {
				return ErrDecryptionFailed
			}
			if err := FinishSSE(scanner); err != nil {
				return nearReadError{err}
			}
			return nil
		}
		event, err := v.decode([]byte(data))
		if err != nil {
			return err
		}
		if event != nil {
			if err := consume(event); err != nil {
				return err
			}
		}
	}
	if scanner.Err() != nil {
		return nearReadError{scanner.Err()}
	}
	return ErrRelayFailed
}

// VerifyStream checks the same authenticated events as the proxy.
func (v *NearV4) VerifyStream(body io.Reader) error {
	return v.readStream(body, func([]byte) error { return nil })
}

// Relay sends authenticated chat JSON or complete SSE events.
func (v *NearV4) Relay(ctx context.Context, w http.ResponseWriter, body io.Reader) (StreamStats, error) {
	var stats StreamStats
	if !v.stream {
		data, err := io.ReadAll(io.LimitReader(body, MaxNonStreamResponseBytes+1))
		if err != nil {
			return stats, &relayError{nearReadError{err}, 502, "NEAR v4 response read failed"}
		}
		if len(data) > MaxNonStreamResponseBytes {
			return stats, &relayError{ErrRelayFailed, 502, "NEAR v4 response read failed"}
		}
		plain, err := v.decode(data)
		if err != nil {
			return stats, &relayError{err, 502, "NEAR v4 response authentication failed"}
		}
		w.Header().Set("Content-Type", "application/json")
		if _, err = w.Write(plain); err != nil {
			return stats, ErrRelayFailed
		}
		return stats, nil
	}
	sw, err := newSSEStreamWriter(w)
	if err != nil {
		return stats, err
	}
	var first time.Time
	err = v.readStream(body, func(event []byte) error {
		if err := sw.writeData(string(event)); err != nil {
			return ErrRelayFailed
		}
		stats.Forwarded++
		stats.recordChunk(string(event), &first)
		notifyChunk(ctx, len(event))
		return nil
	})
	if err != nil {
		status := 0
		if !sw.headerWritten {
			status = http.StatusBadGateway
		}
		return stats, &relayError{err, status, "NEAR v4 stream failed"}
	}
	if err := sw.writeDone(); err != nil {
		return stats, ErrRelayFailed
	}
	stats.EndMarkerSeen = true
	return stats, nil
}
