package verify

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/net/http2"
)

type inspectProbe struct {
	http.RoundTripper
	t *testing.T
}

func (p inspectProbe) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.GetBody != nil || req.Close || req.Header.Get("Connection") != "" {
		p.t.Error("probe enables replay or requests connection closure")
	}
	return p.RoundTripper.RoundTrip(req)
}
func (p inspectProbe) CloseIdleConnections() {
	p.RoundTripper.(interface{ CloseIdleConnections() }).CloseIdleConnections()
}
func TestVeniceProbeTransport(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		model, err := e2ee.NewVeniceSession()
		if err != nil {
			t.Fatal(err)
		}
		defer model.Zero()
		raw := &attestation.RawAttestation{SigningKey: model.ClientPubKeyHex()}
		for _, mode := range []string{"success", "error", "cancel", "reset"} {
			for _, record := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/capture=%t", mode, record), func(t *testing.T) {
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					var calls atomic.Int32
					closed := make(chan struct{}, 1)
					ts := a.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						switch mode {
						case "cancel":
							// Finish the request body before cancellation and wait for the
							// disconnect. A simultaneous 200 response can win the race.
							if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
								t.Error(err)
								return
							}
							cancel()
							select {
							case <-r.Context().Done():
							case <-time.After(2 * time.Second):
								t.Error("client did not cancel the request")
							}
							return
						case "error":
							w.WriteHeader(http.StatusForbidden)
							return
						}
						b, err := hex.DecodeString(r.Header.Get("X-Venice-Tee-Client-Pub-Key"))
						if err != nil {
							t.Error(err)
							return
						}
						key, err := secp256k1.ParsePubKey(b)
						if err != nil {
							t.Error(err)
							return
						}
						ct, err := e2ee.EncryptVenice([]byte("test"), key)
						if err != nil {
							t.Error(err)
							return
						}
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: [DONE]\n\n", ct)
					}), func(ts *httptest.Server) {
						ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
							if state == http.StateClosed {
								select {
								case closed <- struct{}{}:
								default:
								}
							}
						}
						if mode == "reset" {
							ts.TLS.NextProtos = []string{"h2"}
							ts.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){"h2": func(_ *http.Server, c *tls.Conn, _ http.Handler) {
								testtls.ResetConsumedPosts(t, c, &calls, http2.ErrCodeRefusedStream)
							}}
						}
					})
					defer ts.Close()
					if record {
						var capture verificationCapture
						ctx = withE2EERecorder(ctx, func(base http.RoundTripper) http.RoundTripper { return capture.recordE2EE(inspectProbe{base, t}) })
					}
					got := testE2EEVenice(ctx, raw, &config.Provider{BaseURL: ts.URL, APIKey: "test"}, "/api/v1/chat/completions", "model")
					if calls.Load() != 1 || (got.Err == nil) != (mode == "success") {
						t.Fatalf("posts=%d error=%v", calls.Load(), got.Err)
					}
					select {
					case <-closed:
					case <-time.After(2 * time.Second):
						t.Fatal("probe left connection open")
					}
				})
			}
		}
	})
}
