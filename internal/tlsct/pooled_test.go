package tlsct

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestPooledTransportHandshakeBudgets(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct {
			name      string
			budget    time.Duration
			wantError bool
		}{
			{"stalled", 10 * time.Millisecond, true},
			{"slow_success", time.Second, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				}))
				handshakeConfig := ts.TLS.Clone()
				ts.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
					time.Sleep(50 * time.Millisecond)
					return handshakeConfig, nil
				}
				base := newPooledTransport(time.Second, tc.budget)
				base.MaxConnsPerHost = 1
				client := NewHTTPClientWithTransport(time.Second, base, CTLive)
				defer base.CloseIdleConnections()
				for range 2 {
					resp, err := client.Get(ts.URL)
					if resp != nil {
						resp.Body.Close()
					}
					if (err != nil) != tc.wantError {
						t.Fatalf("handshake error = %v", err)
					}
					if errors.Is(err, context.DeadlineExceeded) {
						t.Fatal("handshake did not release its connection slot within its budget")
					}
				}
			})
		}
	})
}

func TestPooledTransportHTTP2(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Error("HTTP/2 was not negotiated")
			}
			if r.Header.Get("Connection") != "" {
				t.Error("unexpected Connection header")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		base := NewPooledTransport()
		if base.MaxConnsPerHost != 16 || base.TLSHandshakeTimeout != 5*time.Minute || base.DialContext == nil {
			t.Fatal("missing finite transport limits")
		}
		client := NewHTTPClientWithTransport(5*time.Second, base, CTLive)
		defer base.CloseIdleConnections()
		resp, err := client.Get(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
}

func TestPooledTransportConnectionWaitCancellation(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		entered := make(chan struct{})
		release := make(chan struct{})
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer close(release)
		base := NewPooledTransport()
		base.MaxConnsPerHost = 1
		base.ForceAttemptHTTP2 = false
		client := NewHTTPClientWithTransport(5*time.Second, base, CTLive)
		defer base.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL, http.NoBody)
			if err != nil {
				done <- err
				return
			}
			resp, err := client.Do(req)
			if resp != nil {
				resp.Body.Close()
			}
			done <- err
		}()
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		waitCtx, stop := context.WithTimeout(ctx, 25*time.Millisecond)
		defer stop()
		req, err := http.NewRequestWithContext(waitCtx, http.MethodGet, ts.URL, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if resp != nil {
			resp.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting request: %v", err)
		}
		cancel()
		<-done
	})
}

// ProxyFromEnvironment caches configuration, so test it in a fresh process.
func TestPooledTransportProxyEnvironment(t *testing.T) {
	if os.Getenv("TEEP_PROXY_ENV_TEST") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestPooledTransportProxyEnvironment$")
		for _, entry := range os.Environ() {
			name, _, _ := strings.Cut(entry, "=")
			if !strings.Contains(strings.ToUpper(name), "PROXY") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, "TEEP_PROXY_ENV_TEST=1", "HTTPS_PROXY=https://proxy.example:8443", "NO_PROXY=direct.example")
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("proxy environment test: %v: %s", err, output)
		}
		return
	}
	transport := NewPooledTransport()
	if transport.Proxy == nil {
		t.Fatal("missing environment proxy selection")
	}
	for _, tc := range []struct{ host, want string }{{"upstream.example", "https://proxy.example:8443"}, {"direct.example", ""}} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+tc.host, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := transport.Proxy(req)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if proxy != nil {
			got = proxy.String()
		}
		if got != tc.want {
			t.Errorf("%s proxy = %q, want %q", tc.host, got, tc.want)
		}
	}
}

func TestSocketBudgetRejectsInvalidConfiguration(t *testing.T) {
	for name, construct := range map[string]func(){
		"zero limit":                  func() { NewSocketBudget(0) },
		"attestation limit below two": func() { NewAttestationSocketBudget(1) },
		"fresh view of nil budget":    func() { (*SocketBudget)(nil).Fresh() },
		"client with nil budget":      func() { NewHTTPClientWithBudget(time.Second, nil, CTDisabled) },
	} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("invalid socket budget accepted")
				}
			}()
			construct()
		})
	}
}

func TestNewSPKIPinnedHTTPClientWithBudget(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ts := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		}))
		u, err := url.Parse(ts.URL)
		if err != nil {
			t.Fatal(err)
		}
		fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
		identity, err := NewTransportIdentity(u.Host, hex.EncodeToString(fp[:]))
		if err != nil {
			t.Fatal(err)
		}

		budget := NewSocketBudget(1)
		c1, err := NewSPKIPinnedHTTPClientWithBudget(t.Context(), 5*time.Second, budget, identity, CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c1.CloseIdleConnections)
		c2, err := NewSPKIPinnedHTTPClientWithBudget(t.Context(), 5*time.Second, budget, identity, CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c2.CloseIdleConnections)

		resp, err := c1.Get(ts.URL)
		if err != nil {
			t.Fatalf("first pinned client failed: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		// Budget limit is 1; second pinned pool must fail with ErrConnectionCapacity.
		respCap, err := c2.Get(ts.URL)
		if respCap != nil {
			respCap.Body.Close()
		}
		if !errors.Is(err, ErrConnectionCapacity) {
			t.Fatalf("second pinned client err = %v, want ErrConnectionCapacity", err)
		}

		// Closing c1 releases the permit for c2.
		c1.CloseIdleConnections()
		resp2, err := c2.Get(ts.URL)
		if err != nil {
			t.Fatalf("second pinned client after release: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp2.Body)
		resp2.Body.Close()

		// Canceled parent context must prevent new dials.
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		c3, err := NewSPKIPinnedHTTPClientWithBudget(canceledCtx, 5*time.Second, NewSocketBudget(1), identity, CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c3.CloseIdleConnections)
		respCanceled, err := c3.Get(ts.URL)
		if respCanceled != nil {
			respCanceled.Body.Close()
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled parent context err = %v, want context.Canceled", err)
		}
	})
}

func TestNewSPKIPinnedHTTPClientWithBudget_ConcurrentParentCancelRace(t *testing.T) {
	identity, err := NewTransportIdentity("example.com", strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	for range 64 {
		parent, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		wg.Go(cancel)
		client, err := NewSPKIPinnedHTTPClientWithBudget(parent, time.Second, NewSocketBudget(1), identity, CTDisabled)
		if err != nil {
			t.Fatal(err)
		}
		client.CloseIdleConnections()
		wg.Wait()
	}
}
