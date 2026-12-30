package aciv2test

import (
	"bytes"
	"log/slog"
	"sync"
	"testing"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

// CheckReceiptLogs returns a scoped debug logger that captures diagnostics
// without mutating package-level slog.Default. At test cleanup it verifies
// that no receipt identifier or unknown receipt member name was logged.
func CheckReceiptLogs(t *testing.T) *slog.Logger {
	t.Helper()
	var buf syncBuffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	t.Cleanup(func() {
		raw := buf.Bytes()
		for _, marker := range []string{"rcpt-1", "rcpt-wrong-body", "private_receipt_member"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Error("receipt identifier or unknown member reached diagnostics")
			}
		}
	})
	return logger
}
