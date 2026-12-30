package e2ee

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

const (
	// sseScannerBufSize is the bufio.Scanner buffer for SSE parsing.
	// Encrypted chunks can be large; 1 MiB is sufficient.
	sseScannerBufSize = 1 << 20 // 1 MiB
)

// sseScannerBufPool reuses 1 MiB scanner buffers across SSE requests.
var sseScannerBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, sseScannerBufSize)
		return &buf
	},
}

// SSEData returns an SSE data field, removing its one optional leading space.
// A field without a colon has an empty value under the SSE framing rules.
func SSEData(line string) (string, bool) {
	field, value, _ := strings.Cut(line, ":")
	return strings.TrimPrefix(value, " "), field == "data"
}

// splitSSELine accepts LF, CRLF, and CR without exposing embedded line breaks
// to a downstream SSE parser.
func splitSSELine(data []byte, atEOF bool) (advance int, token []byte) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		end := i + 1
		if data[i] == '\r' {
			if end == len(data) && !atEOF {
				return 0, nil
			}
			if end < len(data) && data[end] == '\n' {
				end++
			}
		}
		return end, data[:i]
	}
	if atEOF && len(data) > 0 {
		return len(data), data
	}
	return 0, nil
}

// CheckSSEEvent rejects an explicit provider error event without exposing its data.
func CheckSSEEvent(line string) error {
	if event, ok := strings.CutPrefix(line, "event:"); ok && strings.TrimSpace(event) == "error" {
		return errors.New("upstream SSE error event")
	}
	return nil
}

// CheckStreamLine applies the response framing rules before any line
// reaches the client. ACI v2.1 authenticates JSON data events only.
// Ignore comments and empty lines and reject all other SSE fields.
func CheckStreamLine(line string, session Decryptor) (ignore bool, err error) {
	if aci, ok := session.(*ACIv2Session); ok && aci.IsV21() {
		if line == "" || strings.HasPrefix(line, ":") {
			return true, nil
		}
		data, ok := SSEData(line)
		if !ok {
			return false, fmt.Errorf("%w: invalid ACI v2.1 event line", ErrDecryptionFailed)
		}
		if data == "[DONE]" {
			return false, aci.v21.checkCompletedTools()
		}
		return false, nil
	}
	return false, CheckSSEEvent(line)
}

// CheckSSEEndMarker requires the NEAR chat completion marker. Other protocols
// retain their own completion rules, including EHBP frame authentication.
func CheckSSEEndMarker(session Decryptor, endpoint EndpointType, seen bool) error {
	if _, near := session.(*NearCloudSession); near && (endpoint == EndpointChat || endpoint == EndpointCompletions) && !seen {
		return errors.New("NEAR SSE stream ended without [DONE]")
	}
	// E2EE v2 requires the [DONE] marker. The marker is not authenticated:
	// the signed ACI receipt, which teep checks for Phala Cloud, shows that
	// the stream is complete.
	if _, v2 := session.(*ACIv2Session); v2 && !seen {
		return fmt.Errorf("%w: E2EE v2 SSE stream ended without [DONE]", ErrDecryptionFailed)
	}
	return nil
}

// FinishSSE reads to EOF after the application end marker. Only bounded empty
// lines and SSE comments may follow it. Reading through the scanner preserves
// buffered bytes and propagates errors from an underlying authenticated reader.
// Each line uses two bytes of the budget for its possible CRLF terminator,
// including LF, CR, and unterminated lines whose terminators are no longer known.
func FinishSSE(scanner *bufio.Scanner) error {
	const maxTrailingBytes = 64 << 10
	remaining := maxTrailingBytes
	for scanner.Scan() {
		line := scanner.Text()
		remaining -= len(line) + 2
		if remaining < 0 {
			return errors.New("SSE data after end marker exceeds limit")
		}
		if line != "" && !strings.HasPrefix(line, ":") {
			return errors.New("unexpected SSE data after end marker")
		}
	}
	return scanner.Err()
}

// NewSSEScanner creates a bufio.Scanner backed by a pooled 1 MiB buffer.
// The caller must call the returned cleanup function (defer it) to return
// the buffer to the pool.
func NewSSEScanner(body io.Reader) (scanner *bufio.Scanner, cleanup func()) {
	return newSSEScanner(body, -1)
}

// In bounded reassembly the last byte is an overflow check. A line
// containing it can be truncated and must never reach the decryptor.
func newSSEScanner(body io.Reader, remaining int64) (scanner *bufio.Scanner, cleanup func()) {
	scanner = bufio.NewScanner(body)
	first := true
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		// Scan calls split with atEOF=true after any non-EOF read error.
		// Yield every complete newline-terminated line first so readers that
		// return complete events alongside a read error still reach the
		// decryptor, then stop with the read error instead of yielding an
		// unterminated trailing fragment.
		readErr := scanner.Err()
		advance, line := splitSSELine(data, atEOF && readErr == nil)
		if line == nil && atEOF && readErr != nil {
			return 0, nil, readErr
		}
		if remaining >= 0 {
			if int64(advance) > remaining {
				return 0, nil, errors.New("SSE line exceeds reassembly budget")
			}
			remaining -= int64(advance)
		}
		if first && line != nil {
			line = bytes.TrimPrefix(line, []byte("\uFEFF"))
			first = false
		}
		return advance, line, nil
	})
	bufp, ok := sseScannerBufPool.Get().(*[]byte)
	if !ok {
		panic("sseScannerBufPool: unexpected type")
	}
	scanner.Buffer((*bufp)[:cap(*bufp)], sseScannerBufSize)
	return scanner, func() {
		clear(*bufp)
		sseScannerBufPool.Put(bufp)
	}
}

// ScanSSE scans an SSE stream with a pooled 1 MiB buffer, applying
// CheckStreamLine, [DONE] completion via FinishSSE, and scanner error checks.
// When budget >= 0, total scanned bytes are bounded by budget.
// handle is called for every non-ignored line other than [DONE].
func ScanSSE(body io.Reader, budget int64, session Decryptor, handle func(line, data string, isData bool) error) (seenDone bool, err error) {
	scanner, cleanup := newSSEScanner(body, budget)
	defer cleanup()
	for scanner.Scan() {
		line := scanner.Text()
		ignore, err := CheckStreamLine(line, session)
		if err != nil {
			return false, err
		}
		if ignore {
			continue
		}
		data, isData := SSEData(line)
		if isData && data == "[DONE]" {
			if err := FinishSSE(scanner); err != nil {
				return true, fmt.Errorf("SSE completion: %w", err)
			}
			return true, nil
		}
		if err := handle(line, data, isData); err != nil {
			return false, err
		}
	}
	if err := scanner.Err(); err != nil {
		return false, err
	}
	return false, nil
}

// sseStreamWriter manages lazy SSE header emission and flushing across all
// streaming E2EE relays.
type sseStreamWriter struct {
	w             http.ResponseWriter
	flusher       http.Flusher
	headerWritten bool
}

func newSSEStreamWriter(w http.ResponseWriter) (*sseStreamWriter, error) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, &relayError{fmt.Errorf("%w: streaming not supported", ErrRelayFailed), http.StatusInternalServerError, "streaming not supported"}
	}
	return &sseStreamWriter{w: w, flusher: flusher}, nil
}

func (sw *sseStreamWriter) writeHeaders() {
	if sw.headerWritten {
		return
	}
	sw.w.Header().Set("Content-Type", "text/event-stream")
	sw.w.Header().Set("Cache-Control", "no-cache")
	sw.w.Header().Set("X-Accel-Buffering", "no")
	sw.w.WriteHeader(http.StatusOK)
	sw.headerWritten = true
}

func (sw *sseStreamWriter) writeData(payload string) error {
	sw.writeHeaders()
	if _, err := fmt.Fprintf(sw.w, "data: %s\n\n", payload); err != nil {
		return err
	}
	sw.flusher.Flush()
	return nil
}

func (sw *sseStreamWriter) writeLine(line string) error {
	sw.writeHeaders()
	if _, err := fmt.Fprintf(sw.w, "%s\n", line); err != nil {
		return err
	}
	sw.flusher.Flush()
	return nil
}

func (sw *sseStreamWriter) writeDone() error {
	if _, err := io.WriteString(sw.w, "data: [DONE]\n\n"); err != nil {
		return err
	}
	sw.flusher.Flush()
	return nil
}

// WriteSSEError writes an SSE error event and flushes. Used when streaming
// has already started and we can't use http.Error.
func WriteSSEError(w http.ResponseWriter, flusher http.Flusher, msg string) {
	// Separate the diagnostic from any unfinished event only after the
	// caller has classified the failure and invalidated stale authorization.
	fmt.Fprintf(w, "\n\nevent: error\ndata: {\"error\":{\"message\":%q,\"type\":\"decryption_error\"}}\n\n", msg)
	flusher.Flush()
}

// SafePrefix returns up to n characters of s for safe use in log messages.
func SafePrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
