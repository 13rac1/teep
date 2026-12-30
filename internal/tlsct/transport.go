package tlsct

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

type privateURLKey struct{}

// WithPrivateURL marks a request whose path contains a private identifier.
// Transport errors can repeat the URL.
func WithPrivateURL(ctx context.Context) context.Context {
	return context.WithValue(ctx, privateURLKey{}, true)
}

// PrivateURL reports whether transport and replay diagnostics must omit the URL.
func PrivateURL(ctx context.Context) bool {
	return ctx.Value(privateURLKey{}) != nil
}

// loggingTransport logs every outgoing HTTP request at DEBUG level.
type loggingTransport struct {
	base   http.RoundTripper
	logger *slog.Logger
}

// WrapLogging wraps a transport with DEBUG-level request/response logging.
// Logs method, host, path, status, content-type, content-length, and elapsed
// time. Query parameters are omitted for nonce safety.
func WrapLogging(base http.RoundTripper) http.RoundTripper {
	return &loggingTransport{base: base}
}

func (t *loggingTransport) CloseIdleConnections() { closeIdleConnections(t.base) }

func closeIdleConnections(base http.RoundTripper) {
	if closer, ok := base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (t *loggingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	start := time.Now()
	resp, err := t.base.RoundTrip(req)
	elapsed := time.Since(start)

	host := req.URL.Host
	path := req.URL.Path
	var diagnostic any = err
	if PrivateURL(req.Context()) {
		path = "[private]"
		diagnostic = "private request failed"
	}

	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		err = SanitizeTransportError(err)
		if !PrivateURL(req.Context()) {
			diagnostic = err
		}
		t.log().DebugContext(req.Context(), "http request failed",
			"method", req.Method,
			"host", host,
			"path", path,
			"elapsed", elapsed,
			"err", diagnostic,
		)
		return nil, err
	}

	t.log().DebugContext(req.Context(), "http request",
		"method", req.Method,
		"host", host,
		"path", path,
		"status", resp.StatusCode,
		"content_type", MediaTypeForLog(resp.Header.Get("Content-Type")),
		"content_length", resp.ContentLength,
		"elapsed", elapsed,
	)
	return resp, nil
}

func (t *loggingTransport) log() *slog.Logger {
	if t.logger != nil {
		return t.logger
	}
	return slog.Default()
}

type sanitizedTransportError struct {
	msg string
	err error
}

func (e *sanitizedTransportError) Error() string { return e.msg }
func (e *sanitizedTransportError) Unwrap() error { return e.err }

// SanitizeTransportError wraps raw HTTP wire-parsing errors (which can quote
// malformed status lines or unsupported Transfer-Encoding header values from an
// upstream response) with a non-secret message while preserving typed causes
// via Unwrap for retry, trust, proxy, and cancellation classification.
func SanitizeTransportError(err error) error {
	if err == nil {
		return nil
	}
	if isSafeTransportError(err) {
		return err
	}
	return &sanitizedTransportError{msg: "upstream HTTP protocol error", err: err}
}

func isSafeTransportError(err error) bool {
	if err == nil {
		return true
	}
	if _, ok := errors.AsType[*privateTransportError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*sanitizedTransportError](err); ok {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrConnectionCapacity) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	if IsTrustFailure(err) || isProxyFailure(err) {
		return true
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*net.AddrError](err); ok {
		return true
	}
	if _, ok := errors.AsType[syscall.Errno](err); ok {
		return true
	}
	if urlErr, ok := errors.AsType[*url.Error](err); ok && urlErr.Err != nil {
		return isSafeTransportError(urlErr.Err)
	}
	return false
}

// MediaTypeForLog returns the type/subtype media type of a Content-Type value,
// without its parameters, when it parses as a media type and is at most 64
// bytes; "" for an empty value; and "other" for any other value. The upstream
// chooses the header, so logs and errors name only the sanitized media type.
func MediaTypeForLog(contentType string) string {
	if contentType == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.Contains(mediaType, "/") || len(mediaType) > 64 {
		return "other"
	}
	return mediaType
}

// countingTransport wraps a transport to count requests and errors.
type countingTransport struct {
	base      http.RoundTripper
	onRequest func()
	onError   func()
}

// WrapCounting wraps a transport to call onRequest before each request and
// onError on transport failures. Nil callbacks are no-ops.
func WrapCounting(base http.RoundTripper, onRequest, onError func()) http.RoundTripper {
	return &countingTransport{base: base, onRequest: onRequest, onError: onError}
}

func (t *countingTransport) CloseIdleConnections() { closeIdleConnections(t.base) }

func (t *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.onRequest != nil {
		t.onRequest()
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		if t.onError != nil {
			t.onError()
		}
		return nil, err
	}
	return resp, nil
}

// tls12FallbackTransport routes requests by host. Hosts in the fallback
// map use a separate TLS 1.2 transport; everything else uses the default.
type tls12FallbackTransport struct {
	Default  http.RoundTripper
	Hosts    map[string]http.RoundTripper
	warnOnce sync.Once
}

func (t *tls12FallbackTransport) CloseIdleConnections() {
	closeIdleConnections(t.Default)
	for _, transport := range t.Hosts {
		closeIdleConnections(transport)
	}
}

// NewTLS12FallbackTransport wraps defaultRT with a host-dispatch layer.
// Requests to any host in tls12Hosts are routed through a separate
// http.Transport with MinVersion TLS 1.2 (no CT). All other requests use
// defaultRT unchanged.
//
// Hosts may be specified as bare hostnames ("kdsintf.amd.com") or with an
// explicit port ("kdsintf.amd.com:443"); the port is stripped before lookup
// so requests with explicit default ports still match.
//
// This exists because AMD KDS (kdsintf.amd.com) does not support TLS 1.3.
// TODO: remove when AMD KDS adds TLS 1.3 support.
func NewTLS12FallbackTransport(defaultRT http.RoundTripper, tls12Hosts ...string) http.RoundTripper {
	if len(tls12Hosts) == 0 {
		return defaultRT
	}
	fallback := NewPooledTransport()
	return newTLS12FallbackTransport(defaultRT, fallback, fallback, tls12Hosts)
}

// NewTLS12FallbackTransportWithBudget includes the nested pool in shared admission.
func NewTLS12FallbackTransportWithBudget(defaultRT http.RoundTripper, budget *SocketBudget, tls12Hosts ...string) http.RoundTripper {
	pool := newBudgetedPool(budget)
	return newTLS12FallbackTransport(defaultRT, pool.Transport, pool, tls12Hosts)
}

func newTLS12FallbackTransport(defaultRT http.RoundTripper, fallback *http.Transport, rt http.RoundTripper, tls12Hosts []string) http.RoundTripper {
	fallback.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	fallback.ForceAttemptHTTP2 = false

	return NewTLS12FallbackTransportWithFallback(defaultRT, rt, tls12Hosts)
}

// NewTLS12FallbackTransportWithFallback is the testable core of
// NewTLS12FallbackTransport: it accepts the fallback RoundTripper directly so
// tests can verify host routing without performing a real TLS 1.2 handshake.
// Production code should use NewTLS12FallbackTransport, which constructs a
// real TLS 1.2 transport internally.
func NewTLS12FallbackTransportWithFallback(defaultRT, fallback http.RoundTripper, tls12Hosts []string) http.RoundTripper {
	hosts := make(map[string]http.RoundTripper, len(tls12Hosts))
	for _, h := range tls12Hosts {
		hosts[hostKey(h)] = fallback
	}
	return &tls12FallbackTransport{Default: defaultRT, Hosts: hosts}
}

func (t *tls12FallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Strip the port from req.URL.Host so that explicit default ports
	// (e.g. "kdsintf.amd.com:443") still match the fallback map, which is
	// keyed by bare hostname.
	host := req.URL.Hostname()
	if host == "" {
		// Hostname() returns "" when Host has no port and is empty; fall
		// back to the raw Host so malformed requests still fail loudly
		// through the default transport rather than silently matching.
		host = req.URL.Host
	}
	if rt, ok := t.Hosts[host]; ok {
		// TODO: remove TLS 1.2 fallback when AMD KDS supports TLS 1.3.
		t.warnOnce.Do(func() {
			slog.Warn("using TLS 1.2 fallback for host (no TLS 1.3 support)",
				"host", host)
		})
		return rt.RoundTrip(req)
	}
	return t.Default.RoundTrip(req)
}

// hostKey normalizes a host (possibly with a port) to its bare hostname for
// use as a fallback map key. Used by NewTLS12FallbackTransport so callers may
// pass either "kdsintf.amd.com" or "kdsintf.amd.com:443".
func hostKey(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil && host != "" {
		return host
	}
	return h
}
