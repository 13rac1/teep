package tlsct

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serveRawTLSResponse(t *testing.T, rawResponse string) (url string, client *http.Client) {
	t.Helper()
	// Borrow a valid loopback TLS certificate from httptest.NewTLSServer.
	ref := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ref.TLS.Certificates[0]
	client = ref.Client()
	ref.Close()

	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					line, err := r.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				_, _ = io.WriteString(c, rawResponse)
			}(conn)
		}
	}()
	return "https://" + ln.Addr().String(), client
}

func TestLoggingTransportSanitizesRawHTTPParseErrors(t *testing.T) {
	t.Parallel()
	const marker = "SYNTHETIC_UPSTREAM_MARKER_777"
	for _, tc := range []struct {
		name string
		wire string
	}{
		{"malformed_status_line", "HTTP/1.1 " + marker + " Bad\r\n\r\n"},
		{"unsupported_transfer_encoding", "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + marker + "\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			targetURL, client := serveRawTLSResponse(t, tc.wire)
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
			client.Transport = &loggingTransport{base: client.Transport, logger: logger}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, targetURL+"/v1/chat/completions", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			if err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("%s: returned error leaked upstream marker: %v", tc.name, err)
			}
			if strings.Contains(logs.String(), marker) {
				t.Errorf("%s: DEBUG log leaked upstream marker: %s", tc.name, logs.String())
			}
			if !strings.Contains(err.Error(), "upstream HTTP protocol error") {
				t.Errorf("%s: unexpected sanitized error text: %v", tc.name, err)
			}
		})
	}
}

func TestSanitizeTransportErrorPreservesTypedErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"canceled", context.Canceled},
		{"deadline", context.DeadlineExceeded},
		{"capacity", ErrConnectionCapacity},
		{"spki", &SPKIMismatchError{Authority: "a.example", Expected: "aa", Observed: "bb"}},
	} {
		got := SanitizeTransportError(tc.err)
		if !errors.Is(got, tc.err) {
			t.Errorf("%s: errors.Is failed for %v", tc.name, got)
		}
		if got.Error() != tc.err.Error() {
			t.Errorf("%s: message changed from %q to %q", tc.name, tc.err.Error(), got.Error())
		}
	}
}
