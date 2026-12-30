package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

// TestPinnedProbeClosesHTTP2SocketOnCancel verifies that both runProbeAttempts
// and sessionClientFactory use a budgetedPool-backed transport so canceling a
// mid-stream HTTP/2 request closes the underlying TCP socket immediately rather
// than leaving it open in the transport pool.
func TestPinnedProbeClosesHTTP2SocketOnCancel(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()

		newH2Server := func(t *testing.T, handler http.Handler) (*httptest.Server, <-chan struct{}) {
			t.Helper()
			closed := make(chan struct{}, 1)
			ts := authority.NewTLSServerWithConfig(t, handler, func(s *httptest.Server) {
				s.EnableHTTP2 = true
				s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateClosed {
						select {
						case closed <- struct{}{}:
						default:
						}
					}
				}
			})
			t.Cleanup(ts.Close)
			return ts, closed
		}

		t.Run("runProbeAttempts", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			gw := aciv2test.New(t)
			ts, closed := newH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("expected HTTP/2, got %s", r.Proto)
				}
				if _, err := io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("X-Aci-Keyset-Digest", "sha256:"+hex.EncodeToString(make([]byte, 32)))
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				cancel()
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
					t.Error("client did not cancel HTTP/2 stream")
				}
			}))

			route, err := provider.NewResolvedRoute(ts.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
			opts := withProvider(t, &Options{
				ProviderName: "phalacloud",
				Provider:     &config.Provider{BaseURL: ts.URL, APIKey: "test", E2EE: true},
				ModelName:    "qwen/model",
				Offline:      true,
			})
			notAfter := time.Now().Add(time.Hour).Unix()
			report := &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI: &attestation.ACIReportState{
					V2Permitted:    true,
					KeysetNotAfter: notAfter,
					PinnedSessions: []attestation.ACIPinnedSession{{ID: pinnedSessionID, EstablishedAt: notAfter - 7200, ExpiresAt: notAfter}},
				},
				TLSAuthority: route.Authority(),
				TLSKeyFP:     hex.EncodeToString(fp[:]),
				Factors: []attestation.FactorResult{
					{Name: attestation.FactorACIKeyCustody, Status: attestation.Pass},
					{Name: attestation.FactorTEEReportData, Status: attestation.Pass},
					{Name: attestation.FactorE2EEUsable, Status: attestation.Skip, Deferred: true, Enforced: true},
				},
			}
			initial := verificationOutcome{
				raw:    &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex(), ACIKeysetNotAfter: notAfter},
				report: report,
			}
			_, err = runProbeAttempts(ctx, opts, &route, initial, time.Now, func(context.Context, *Options, *provider.ResolvedRoute) (verificationOutcome, error) {
				t.Fatal("unexpected refresh after cancellation")
				return verificationOutcome{}, nil
			})
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("pinned probe left HTTP/2 socket open after cancellation")
			}
		})

		t.Run("sessionClientFactory", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()

			ts, closed := newH2Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("expected HTTP/2, got %s", r.Proto)
				}
				w.WriteHeader(http.StatusOK)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				cancel()
				select {
				case <-r.Context().Done():
				case <-time.After(2 * time.Second):
					t.Error("client did not cancel HTTP/2 session request")
				}
			}))

			route, err := provider.NewResolvedRoute(ts.URL, "")
			if err != nil {
				t.Fatal(err)
			}
			fp := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
			identity, err := tlsct.NewTransportIdentity(route.Authority(), hex.EncodeToString(fp[:]))
			if err != nil {
				t.Fatal(err)
			}
			factory := sessionClientFactory(ctx, &Options{Offline: true}, nil)
			client, err := factory(identity)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/aci/sessions", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			client.CloseIdleConnections()
			select {
			case <-closed:
			case <-time.After(2 * time.Second):
				t.Fatal("session client left HTTP/2 socket open after CloseIdleConnections")
			}
		})
	})
}
