package tlsct

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct/testtls"
	"golang.org/x/net/http2"
)

func TestHTTP2ConcurrentStreamConnectionBound(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		var requests, carried atomic.Int32
		var carrying sync.Map // server connections that carried a request
		held := make(chan struct{}, 4)
		release := make(chan struct{})
		server := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 {
				t.Error("HTTP/2 not negotiated")
			}
			if _, seen := carrying.LoadOrStore(r.RemoteAddr, struct{}{}); !seen {
				carried.Add(1)
			}
			if r.URL.Path == "/warm" {
				_, _ = io.WriteString(w, "ok")
				return
			}
			requests.Add(1)
			select {
			case held <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}), func(ts *httptest.Server) {
			ts.Config.TLSConfig = ts.TLS
			if err := http2.ConfigureServer(ts.Config, &http2.Server{MaxConcurrentStreams: 2}); err != nil {
				t.Fatal(err)
			}
		})
		defer server.Close()
		fp := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)
		transport := NewPooledTransport()
		transport.MaxConnsPerHost = 2
		// Go's HTTP/2 pool can dial a socket and then discard it: a stream
		// that ended can still count against the first connection while the
		// socket is dialed. The discarded socket holds its permit until its
		// asynchronous Close, so the test counts the open client sockets.
		var open, peak atomic.Int32
		dial := transport.DialContext
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if err != nil {
				return nil, err
			}
			storeMax(&peak, open.Add(1))
			return &countedConn{Conn: conn, open: &open}, nil
		}
		client, err := NewSPKIPinnedHTTPClientWithTransport(0, transport, pinnedTestIdentity(t, server.URL, hex.EncodeToString(fp[:])), CTLive)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		warm, err := client.Get(server.URL + "/warm")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, warm.Body)
		warm.Body.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		request := func(path string) error {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+path, http.NoBody)
			if err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, err = io.Copy(io.Discard, resp.Body)
			return err
		}
		var wg sync.WaitGroup
		defer wg.Wait()
		defer cancel()
		for range 4 {
			// A discarded socket closes before the next held request dials.
			for open.Load() > carried.Load() && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			if ctx.Err() != nil {
				t.Fatalf("a socket that carried no request stayed open: open=%d carried=%d", open.Load(), carried.Load())
			}
			wg.Go(func() {
				for {
					// When the first connection is full, Go's HTTP/2 path
					// can dial for a request and then hand the request
					// that full connection. The request fails on it, Go
					// stops counting the connection against
					// MaxConnsPerHost, and dials again. The first dial
					// still holds the second socket permit, so the budget
					// refuses the second dial. The request then tries
					// again, as a client does after a capacity error, and
					// uses the connection of the first dial.
					err := request("/hold")
					if !errors.Is(err, ErrConnectionCapacity) {
						if err != nil {
							t.Errorf("held request: %v", err)
						}
						return
					}
					select {
					case <-ctx.Done():
						t.Errorf("held request: %v", err)
						return
					case <-time.After(time.Millisecond):
					}
				}
			})
			select {
			case <-held:
			case <-ctx.Done():
				t.Fatal("stream capacity did not fill")
			}
		}
		var excess sync.WaitGroup
		for range 12 {
			excess.Go(func() {
				if err := request("/excess"); !errors.Is(err, ErrConnectionCapacity) {
					t.Errorf("excess request: %v; want capacity error", err)
				}
			})
		}
		excess.Wait()
		if ctx.Err() != nil {
			t.Fatal("overload waited for the caller deadline")
		}
		close(release)
		wg.Wait()
		if err := request("/warm"); err != nil {
			t.Fatalf("pool did not recover: %v", err)
		}
		if carried.Load() != 2 || peak.Load() > 2 || requests.Load() != 4 {
			t.Fatalf("connections=%d peak sockets=%d requests=%d; want 2, at most 2, and 4", carried.Load(), peak.Load(), requests.Load())
		}
	})
}

// storeMax sets highest to n when n is larger.
func storeMax(highest *atomic.Int32, n int32) {
	for p := highest.Load(); n > p; p = highest.Load() {
		if highest.CompareAndSwap(p, n) {
			return
		}
	}
}

// countedConn decrements open after Close releases the socket permit.
type countedConn struct {
	net.Conn
	once sync.Once
	open *atomic.Int32
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.open.Add(-1) })
	return err
}
