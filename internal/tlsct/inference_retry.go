package tlsct

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"syscall"
)

// InferenceAttempt records whether any connection was assigned to an attempt.
// The flag remains set across any transport-internal retry.
type InferenceAttempt struct {
	assigned    atomic.Bool
	connections attemptConnections
	timing      inferenceTiming
}

// Context attaches the per-attempt connection assignment trace.
func (a *InferenceAttempt) Context(ctx context.Context) context.Context {
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { a.timing.getConn() },
		GotConn: func(info httptrace.GotConnInfo) {
			a.assigned.Store(true)
			a.connections.gotConn(info.Conn, info.Reused)
			protocol := ""
			if conn, ok := info.Conn.(*tls.Conn); ok {
				protocol = conn.ConnectionState().NegotiatedProtocol
			}
			a.timing.gotConn(protocol)
		},
		TLSHandshakeStart: a.timing.tlsStart,
		TLSHandshakeDone:  func(_ tls.ConnectionState, _ error) { a.timing.tlsDone() },
		WroteRequest:      func(info httptrace.WroteRequestInfo) { a.timing.wroteRequest(info.Err) },
	})
}

// RetryConnectionFailure accepts only typed establishment failures before
// GotConn. TLS verification errors and ambiguous EOF/reset errors do not match.
func (a *InferenceAttempt) RetryConnectionFailure(ctx context.Context, err error) bool {
	if err == nil || errors.Is(err, ErrConnectionCapacity) || ctx.Err() != nil || a.assigned.Load() || IsTrustFailure(err) {
		return false
	}
	if _, ok := errors.AsType[*proxyHandshakeError](err); ok {
		return false
	}
	if dns, ok := errors.AsType[*net.DNSError](err); ok {
		return dns.IsTemporary || dns.IsTimeout
	}
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return op.Op == "dial"
	}
	return false
}

// RunInferenceAttempts permits at most one application retry under one caller
// deadline. The callback cleans up a rejected attempt before requesting retry.
func RunInferenceAttempts[T any](ctx context.Context, attempt func(context.Context) (T, bool, error)) (T, error) {
	var result T
	for n := range 2 {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		value, retry, err := attempt(ctx)
		result = value
		if !retry || n == 1 {
			return result, err
		}
	}
	panic("unreachable inference attempt state")
}

// PrivateTransportError retains transport classifications without retaining
// the request URL or the original error text.
func PrivateTransportError(err error) error {
	if err == nil {
		return nil
	}
	failure := &privateTransportError{reason: TransportReason(err), trust: IsTrustFailure(err), origin: IsOriginTrustFailure(err), proxy: IsProxyFailure(err)}
	if n, ok := errors.AsType[net.Error](err); ok {
		failure.timeout = n.Timeout()
	}
	for _, cause := range []error{ErrSPKIMismatch, ErrConnectionCapacity, context.Canceled, context.DeadlineExceeded, syscall.ECONNREFUSED} {
		if errors.Is(err, cause) {
			failure.causes = append(failure.causes, cause)
		}
	}
	return failure
}

type privateTransportError struct {
	reason                        string
	trust, origin, proxy, timeout bool
	causes                        []error
}

func (e *privateTransportError) Error() string   { return e.reason }
func (e *privateTransportError) Timeout() bool   { return e.timeout }
func (e *privateTransportError) Temporary() bool { return e.timeout }
func (e *privateTransportError) Unwrap() []error { return e.causes }

// IsTrustFailure identifies handshake authentication failures without matching error text.
func IsTrustFailure(err error) bool {
	if f, ok := errors.AsType[*privateTransportError](err); ok {
		return f.trust
	}
	if errors.Is(err, ErrSPKIMismatch) {
		return true
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	_, ok := errors.AsType[*ctVerificationError](err)
	return ok
}

// IsOriginTrustFailure excludes forward-proxy failures: a failed outer TLS
// handshake does not challenge the origin's attested identity or keys.
func IsOriginTrustFailure(err error) bool {
	if f, ok := errors.AsType[*privateTransportError](err); ok {
		return f.origin
	}
	return !isProxyFailure(err) && IsTrustFailure(err)
}

// TransportReason names the class of a failed request for a client. Local
// connection capacity is named first, because it is a failure of teep, not of
// a connection. A forward proxy failure and a certificate transparency failure are named
// before the others: their chains can hold the error of another connection
// (the proxy, or the CT log list download), which must not be reported as a
// failure of the origin.
func TransportReason(err error) string {
	if f, ok := errors.AsType[*privateTransportError](err); ok {
		return f.reason
	}
	netErr, isNetErr := errors.AsType[net.Error](err)
	_, isCT := errors.AsType[*ctVerificationError](err)
	_, isDNS := errors.AsType[*net.DNSError](err)
	switch {
	case errors.Is(err, ErrConnectionCapacity):
		return "outbound connection capacity exhausted"
	case isProxyFailure(err):
		return "proxy connection failed"
	case isCT:
		return "certificate transparency check failed"
	case errors.Is(err, context.Canceled):
		return "request canceled"
	case errors.Is(err, context.DeadlineExceeded), isNetErr && netErr.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case isDNS:
		return "DNS lookup failed"
	case IsTrustFailure(err):
		return "TLS certificate not trusted"
	}
	return "connection failed"
}

// IsProxyFailure reports whether err failed while establishing a forward proxy
// connection (not an origin trust or transport failure).
func IsProxyFailure(err error) bool {
	if f, ok := errors.AsType[*privateTransportError](err); ok {
		return f.proxy
	}
	return isProxyFailure(err)
}

// DoWithoutRedirects executes req on client's transport without running
// net/http.Client's redirect loop. This prevents Go from parsing an upstream
// 3xx Location header before CheckRedirect (which would otherwise fail with an
// error quoting the raw Location value instead of returning the 3xx response).
// Callers must inspect IsRedirectStatus(resp.StatusCode).
func DoWithoutRedirects(client *http.Client, req *http.Request) (*http.Response, error) {
	if client == nil {
		return nil, errors.New("tlsct: nil HTTP client")
	}
	if req == nil || req.URL == nil {
		return nil, errors.New("tlsct: nil HTTP request or URL")
	}
	rt := client.Transport
	if rt == nil {
		return nil, errors.New("tlsct: nil HTTP client transport")
	}
	if client.Timeout > 0 {
		ctx, cancel := context.WithTimeout(req.Context(), client.Timeout)
		req = req.WithContext(ctx)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			cancel()
			return nil, err
		}
		if resp == nil {
			cancel()
			return nil, errors.New("tlsct: nil HTTP response")
		}
		body := resp.Body
		if body == nil {
			body = http.NoBody
		}
		resp.Body = &cancelOnCloseBody{ReadCloser: body, cancel: cancel}
		return resp, nil
	}
	return rt.RoundTrip(req)
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

func isProxyFailure(err error) bool {
	// An origin CT check can fetch the log list through another proxy.
	// Attribute CT failure to the proxy only if its handshake wraps the
	// check, so the download cannot change the identity of the TLS peer.
	ct, hasCT := errors.AsType[*ctVerificationError](err)
	if proxy, ok := errors.AsType[*proxyHandshakeError](err); ok && (!hasCT || errors.Is(proxy, ct)) {
		return true
	}
	op, ok := errors.AsType[*net.OpError](err)
	return ok && op.Op == "proxyconnect" && (!hasCT || errors.Is(op, ct))
}

type ctVerificationError struct{ err error }

func (e *ctVerificationError) Error() string {
	return "certificate transparency check failed: " + e.err.Error()
}
func (e *ctVerificationError) Unwrap() error { return e.err }
