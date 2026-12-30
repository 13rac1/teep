package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestAuthorizedSingleAttempt(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, failure := range []string{"dial", "rejection"} {
			t.Run(failure, func(t *testing.T) {
				var requests, dials atomic.Int32
				upstream := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if r.Header.Get("Ehbp-Encapsulated-Key") == "" {
						t.Error("missing EHBP key")
					}
					w.Header().Set("Content-Type", "application/problem+json")
					w.WriteHeader(http.StatusUnprocessableEntity)
					_, _ = io.WriteString(w, `{"type":"urn:ietf:params:ehbp:error:key-config"}`)
				}))
				server, input, original := authorizedFailureFixture(t, upstream, authorizedTestKey(t))
				input.provider.AllowAuthorizedRetry = false
				base := tlsct.NewPooledTransport()
				dial := base.DialContext
				base.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
					dials.Add(1)
					if failure == "dial" {
						return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
					}
					return dial(ctx, network, address)
				}
				client, err := tlsct.NewSPKIPinnedHTTPClientWithTransport(0, base, original.identity)
				if err != nil {
					t.Fatal(err)
				}
				poolKey := pinnedUpstreamKey{provider: input.provider.Name, authority: input.route.Authority()}
				server.pinnedUpstreams.entries[poolKey] = &pinnedUpstreamEntry{identity: original.identity, client: client, transport: base}
				writer := newInferenceRecorder()
				out := server.handleAuthorizedEndpoint(t.Context(), writer, input)
				fields := diagnosticFields(t, out.summary)
				if writer.Code != http.StatusBadGateway || out.status != "upstream_failed" || fields["inference_attempts"] != int64(1) || fields["retry_reason"] != nil || dials.Load() != 1 {
					t.Fatalf("code=%d status=%s attempts=%v reason=%v dials=%d", writer.Code, out.status, fields["inference_attempts"], fields["retry_reason"], dials.Load())
				}
				current, ok := server.authorizations.acquire(input.key)
				if failure == "dial" {
					if requests.Load() != 0 || !ok || current.generation != original.generation {
						t.Error("failed dial sent a request or invalidated authorization")
					}
				} else if requests.Load() != 1 || ok {
					t.Error("rejection must remove the used authorization without replay")
				}
			})
		}
	})
}
