package tlsct

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestInferenceRetryClassification(t *testing.T) {
	dial := &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
	a := &InferenceAttempt{}
	ctx := a.Context(context.Background())
	if !a.RetryConnectionFailure(ctx, dial) {
		t.Fatal("typed dial failure not retryable")
	}
	for _, err := range []error{ErrConnectionCapacity, &net.OpError{Op: "dial", Err: ErrConnectionCapacity}, io.EOF, ErrSPKIMismatch, &net.OpError{Op: "read", Err: syscall.ECONNRESET}, errors.New("PROTOCOL_ERROR")} {
		if a.RetryConnectionFailure(ctx, err) {
			t.Fatalf("ambiguous/trust failure retryable: %v", err)
		}
	}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { httptrace.ContextClientTrace(ctx).GotConn(httptrace.GotConnInfo{}) })
	}
	wg.Wait()
	if a.RetryConnectionFailure(ctx, dial) {
		t.Fatal("retry permitted after connection assignment")
	}
}

func TestOriginTrustFailureClassification(t *testing.T) {
	certificate := &tls.CertificateVerificationError{Err: errors.New("certificate rejected")}
	ct := &ctVerificationError{err: errors.New("CT rejected")}
	for _, tc := range []struct {
		name          string
		err           error
		trust, origin bool
	}{
		{"origin_certificate", certificate, true, true},
		{"origin_ct", ct, true, true},
		{"origin_spki", ErrSPKIMismatch, true, true},
		{"pooled_proxy_certificate", &net.OpError{Op: "proxyconnect", Err: certificate}, true, false},
		{"pooled_proxy_ct", &net.OpError{Op: "proxyconnect", Err: ct}, true, false},
		{"proxy_certificate", &proxyHandshakeError{cause: certificate}, true, false},
		{"proxy_ct", &proxyHandshakeError{cause: ct}, true, false},
		{"proxy_io", &proxyHandshakeError{cause: io.EOF}, false, false},
		{"proxy_nested_dial", &proxyHandshakeError{cause: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := &url.Error{Op: "Post", URL: "https://origin.example", Err: tc.err}
			if IsTrustFailure(err) != tc.trust || IsOriginTrustFailure(err) != tc.origin {
				t.Fatal("incorrect trust failure scope")
			}
			if !errors.Is(err, tc.err) {
				t.Fatal("handshake cause was lost")
			}
			if attempt := new(InferenceAttempt); attempt.RetryConnectionFailure(t.Context(), err) {
				t.Fatal("handshake failure must not retry inference")
			}
		})
	}
}

func TestInferenceAttemptsBound(t *testing.T) {
	count := 0
	failure := errors.New("retry failed")
	_, err := RunInferenceAttempts(context.Background(), func(context.Context) (int, bool, error) { count++; return count, true, failure })
	if count != 2 || !errors.Is(err, failure) {
		t.Fatalf("attempts=%d err=%v", count, err)
	}
}

func TestTransportReason(t *testing.T) {
	certificate := &tls.CertificateVerificationError{Err: errors.New("certificate rejected")}
	logList := func(err error) error {
		return &ctVerificationError{err: fmt.Errorf("load CT log list: %w", &url.Error{Op: "Get", URL: "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json", Err: err})}
	}
	proxyconnect := func(err error) error { return &net.OpError{Op: "proxyconnect", Net: "tcp", Err: err} }
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"ct_log_list_timeout", logList(context.DeadlineExceeded), "certificate transparency check failed"},
		{"ct_log_list_refused", logList(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), "certificate transparency check failed"},
		{"ct_log_list_dns", logList(&net.DNSError{Err: "no such host", Name: "www.gstatic.com"}), "certificate transparency check failed"},
		{"ct_log_list_http", logList(errors.New("HTTP 503")), "certificate transparency check failed"},
		{"proxy_refused", proxyconnect(syscall.ECONNREFUSED), "proxy connection failed"},
		{"proxy_untrusted", proxyconnect(certificate), "proxy connection failed"},
		{"pinned_proxy_untrusted", &proxyHandshakeError{cause: certificate}, "proxy connection failed"},
		{"origin_untrusted", certificate, "TLS certificate not trusted"},
		{"origin_spki", ErrSPKIMismatch, "TLS certificate not trusted"},
		{"canceled", context.Canceled, "request canceled"},
		{"timeout", context.DeadlineExceeded, "timeout"},
		{"refused", &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "connection refused"},
		{"dns", &net.DNSError{Err: "no such host", Name: "api.example.com"}, "DNS lookup failed"},
		{"capacity", fmt.Errorf("dial: %w", ErrConnectionCapacity), "outbound connection capacity exhausted"},
		{"other", io.EOF, "connection failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := &url.Error{Op: "Get", URL: "https://api.example.com/v1/attest", Err: tc.err}
			if got := TransportReason(err); got != tc.want {
				t.Fatalf("TransportReason = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPrivateTransportError(t *testing.T) {
	marker := errors.New("private-url-marker")
	for _, cause := range []error{
		&tls.CertificateVerificationError{Err: marker}, &ctVerificationError{err: marker},
		&proxyHandshakeError{cause: &ctVerificationError{err: marker}},
		ErrSPKIMismatch, ErrConnectionCapacity, context.Canceled, context.DeadlineExceeded,
		&net.DNSError{Err: marker.Error(), IsTimeout: true}, syscall.ECONNREFUSED,
	} {
		original := &url.Error{Op: "Get", URL: "https://example.com/" + marker.Error(), Err: cause}
		safe := PrivateTransportError(original)
		if safe.Error() != TransportReason(original) || TransportReason(safe) != TransportReason(original) || IsTrustFailure(safe) != IsTrustFailure(original) || IsOriginTrustFailure(safe) != IsOriginTrustFailure(original) {
			t.Errorf("changed classification for %T", cause)
		}
		if errors.Is(safe, marker) || errors.Is(safe, original) || strings.Contains(safe.Error(), marker.Error()) {
			t.Errorf("retained private error for %T", cause)
		}
		for _, sentinel := range []error{ErrSPKIMismatch, ErrConnectionCapacity, context.Canceled, context.DeadlineExceeded, syscall.ECONNREFUSED} {
			if errors.Is(original, sentinel) != errors.Is(safe, sentinel) {
				t.Errorf("lost sentinel for %T", cause)
			}
		}
		if n, ok := errors.AsType[net.Error](safe); !ok || n.Timeout() != original.Timeout() {
			t.Errorf("timeout classification changed for %T", cause)
		}
	}
}

func TestCTProxyFailureScope(t *testing.T) {
	for _, proxy := range []func(error) error{
		func(err error) error { return &net.OpError{Op: "proxyconnect", Net: "tcp", Err: err} },
		func(err error) error { return &proxyHandshakeError{cause: err} },
	} {
		failure := &tls.CertificateVerificationError{Err: errors.New("private marker")}
		originCT := &ctVerificationError{err: fmt.Errorf("load CT log list: %w", &url.Error{Op: "Get", Err: proxy(failure)})}
		for _, tc := range []struct {
			cause  error
			origin bool
			reason string
		}{
			{originCT, true, "certificate transparency check failed"},
			{proxy(originCT), false, "proxy connection failed"},
		} {
			wrapped := &url.Error{Op: "Post", Err: tc.cause}
			for _, err := range []error{wrapped, PrivateTransportError(wrapped)} {
				if !IsTrustFailure(err) || IsOriginTrustFailure(err) != tc.origin || IsProxyFailure(err) == tc.origin || TransportReason(err) != tc.reason || new(InferenceAttempt).RetryConnectionFailure(t.Context(), err) {
					t.Errorf("expected origin=%v and reason %q, got origin=%v proxy=%v and reason %q", tc.origin, tc.reason, IsOriginTrustFailure(err), IsProxyFailure(err), TransportReason(err))
				}
			}
		}
	}
}

func TestDoWithoutRedirectsReturnsMalformedLocation3xx(t *testing.T) {
	const secretLocation = "http://[::1]:bad/secret-prompt-token"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", secretLocation)
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/v1/chat/completions", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	client := srv.Client()
	client.CheckRedirect = RejectRedirect

	resp, err := DoWithoutRedirects(client, req)
	if err != nil {
		t.Fatalf("DoWithoutRedirects returned error on malformed 3xx Location: %v", err)
	}
	defer resp.Body.Close()
	if !IsRedirectStatus(resp.StatusCode) {
		t.Fatalf("status = %d, want 3xx redirect", resp.StatusCode)
	}

	// Nil transport must fail closed instead of falling back to http.DefaultTransport.
	nilResp, err := DoWithoutRedirects(&http.Client{}, req)
	if nilResp != nil {
		nilResp.Body.Close()
	}
	if err == nil {
		t.Fatal("DoWithoutRedirects accepted nil Transport")
	}

	// Positive Timeout wraps resp.Body and preserves redirect status.
	timedClient := srv.Client()
	timedClient.Timeout = 5 * time.Second
	timedResp, err := DoWithoutRedirects(timedClient, req)
	if err != nil {
		t.Fatalf("DoWithoutRedirects(timed) returned error: %v", err)
	}
	if err := timedResp.Body.Close(); err != nil {
		t.Fatalf("timedResp.Body.Close: %v", err)
	}
	if !IsRedirectStatus(timedResp.StatusCode) {
		t.Fatalf("timed status = %d, want 3xx redirect", timedResp.StatusCode)
	}
}

func TestDoWithoutRedirectsSanitizesRawHTTPParseErrors(t *testing.T) {
	const marker = "SUPER_SECRET_RAW_HTTP_HEADER_VALUE"
	rawErr := errors.New(`net/http: unsupported transfer encoding: "` + marker + `"`)
	rt := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, rawErr
	})
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://example.test/v1/chat/completions", http.NoBody)
	if err != nil {
		t.Fatal(err)
	}
	for _, timeout := range []time.Duration{0, 5 * time.Second} {
		client := &http.Client{Transport: WrapLogging(rt), Timeout: timeout}
		resp, err := DoWithoutRedirects(client, req)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Fatalf("timeout=%v: DoWithoutRedirects returned nil error", timeout)
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("timeout=%v: DoWithoutRedirects error leaked upstream HTTP marker: %v", timeout, err)
		}
		if !errors.Is(err, rawErr) {
			t.Fatalf("timeout=%v: DoWithoutRedirects lost wrapped cause: %v", timeout, err)
		}
	}
}
