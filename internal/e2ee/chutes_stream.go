package e2ee

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/13rac1/teep/internal/jsonstrict"
)

// chutesReader joins decrypted chunks. An SSE line can cross chunk boundaries.
type chutesReader struct {
	outer       *bufio.Scanner
	decode      func(string) ([]byte, error)
	pending     []byte
	partialLine bool
	markerSeen  bool
	eof         bool
	failure     error
}

func (r *chutesReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.failure != nil {
			return 0, r.failure
		}
		if r.eof {
			return 0, io.EOF
		}
		r.failure = r.next()
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *chutesReader) next() error {
	for r.outer.Scan() {
		line := r.outer.Text()
		if CheckSSEEvent(line) != nil {
			return errChutesFraming
		}
		data, ok := SSEData(line)
		if !ok {
			continue
		}
		if data == "[DONE]" {
			r.markerSeen = true
			if FinishSSE(r.outer) != nil {
				return errChutesFraming
			}
			r.eof = true
			return nil
		}
		chunk, err := r.decode(data)
		if err != nil {
			return err
		}
		// Preserve complete bare JSON objects on separate lines. Never
		// insert a separator within a fragmented SSE line.
		if len(chunk) > 0 {
			last := chunk[len(chunk)-1]
			partial := last != '\n' && last != '\r'
			if !r.partialLine && partial && bytes.HasPrefix(bytes.TrimSpace(chunk), []byte("{")) && json.Valid(chunk) {
				chunk = append(chunk, '\n')
				partial = false
			}
			r.partialLine = partial
		}
		r.pending = chunk
		return nil
	}
	if r.outer.Err() != nil {
		return errChutesFraming
	}
	r.eof = true
	return nil
}

var errChutesFraming = errors.New("invalid or incomplete Chutes SSE stream")

// ReadChutesStream decodes outer events and delivers complete inner lines.
// The boolean records an observed marker even if later checks fail.
// Callers must check the error before reporting completion.
// Chutes also permits clean EOF without a marker.
func ReadChutesStream(body io.Reader, decode func(string) ([]byte, error), consume func(string) error) (bool, error) {
	outer, releaseOuter := NewSSEScanner(body)
	defer releaseOuter()
	r := &chutesReader{outer: outer, decode: decode}
	inner, releaseInner := NewSSEScanner(r)
	defer releaseInner()
	for inner.Scan() {
		line := inner.Text()
		if CheckSSEEvent(line) != nil {
			return r.markerSeen, errChutesFraming
		}
		data, field := SSEData(line)
		if field && strings.TrimSpace(data) == "[DONE]" || line == "[DONE]" {
			if err := FinishSSE(inner); err != nil {
				if r.failure != nil {
					return true, r.failure
				}
				return true, errChutesFraming
			}
			return true, nil
		}
		if !field {
			if line == "" || strings.HasPrefix(line, ":") {
				if err := consume(line); err != nil {
					return r.markerSeen, err
				}
				continue
			}
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "{") {
				return r.markerSeen, errChutesFraming
			}
			var envelope struct {
				Error json.RawMessage `json:"error,omitempty"`
			}
			if !jsonRawStartsWithToken([]byte(trimmed), '{') {
				return r.markerSeen, errChutesFraming
			}
			if _, _, err := jsonstrict.Unmarshal([]byte(trimmed), &envelope); err != nil || envelope.Error != nil {
				return r.markerSeen, errChutesFraming
			}
			// Frame bare decrypted JSON objects as complete SSE data events so
			// standard SSE consumers parse them consistently.
			if err := consume("data: " + trimmed); err != nil {
				return r.markerSeen, err
			}
			if err := consume(""); err != nil {
				return r.markerSeen, err
			}
			continue
		}
		var envelope struct {
			Error json.RawMessage `json:"error,omitempty"`
		}
		if !jsonRawStartsWithToken([]byte(data), '{') {
			return r.markerSeen, errChutesFraming
		}
		if _, _, err := jsonstrict.Unmarshal([]byte(data), &envelope); err != nil || envelope.Error != nil {
			return r.markerSeen, errChutesFraming
		}
		if err := consume(line); err != nil {
			return r.markerSeen, err
		}
	}
	if r.failure != nil {
		return r.markerSeen, r.failure
	}
	if inner.Err() != nil {
		return r.markerSeen, errChutesFraming
	}
	return r.markerSeen, nil
}
