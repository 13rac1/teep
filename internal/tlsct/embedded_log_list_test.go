package tlsct_test

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	ct "github.com/google/certificate-transparency-go"
	"github.com/google/certificate-transparency-go/loglist3"
	cttls "github.com/google/certificate-transparency-go/tls"
)

func firstUsableEmbeddedLogID(t *testing.T, ll *loglist3.LogList, notAfter time.Time) [sha256.Size]byte {
	t.Helper()
	for _, op := range ll.Operators {
		for _, log := range op.Logs {
			if log.State == nil || log.State.LogStatus() != loglist3.UsableLogStatus {
				continue
			}
			if log.Type != "" && log.Type != "prod" {
				continue
			}
			if log.TemporalInterval != nil && (notAfter.Before(log.TemporalInterval.StartInclusive) || !notAfter.Before(log.TemporalInterval.EndExclusive)) {
				continue
			}
			if len(log.LogID) == sha256.Size {
				var id [sha256.Size]byte
				copy(id[:], log.LogID)
				return id
			}
		}
	}
	t.Fatal("no usable production log found in embedded CT log list for certificate expiry")
	return [sha256.Size]byte{}
}

func syntheticSCTBytes(t *testing.T, logID [sha256.Size]byte, ts time.Time) []byte {
	t.Helper()
	sct := ct.SignedCertificateTimestamp{
		SCTVersion: ct.V1,
		LogID:      ct.LogID{KeyID: logID},
		Timestamp:  uint64(ts.UnixMilli()),
		Signature: ct.DigitallySigned{
			Algorithm: cttls.SignatureAndHashAlgorithm{
				Hash:      cttls.SHA256,
				Signature: cttls.ECDSA,
			},
			Signature: []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01},
		},
	}
	raw, err := cttls.Marshal(sct)
	if err != nil {
		t.Fatalf("marshal synthetic SCT: %v", err)
	}
	return raw
}

func TestOfflineCheckerLoadsEmbeddedLogListWithoutNetwork(t *testing.T) {
	checker := tlsct.NewOfflineChecker()
	mock := &mockRoundTripper{
		handler: func(*http.Request) (*http.Response, error) {
			t.Error("offline checker must not make network requests for CT log list")
			return nil, context.Canceled
		},
	}
	checker.SetLogListHTTP(&http.Client{Transport: mock})

	ll, err := tlsct.LoadLogList(t.Context(), checker)
	if err != nil {
		t.Fatalf("LoadLogList on offline checker: %v", err)
	}
	if ll == nil || len(ll.Operators) == 0 {
		t.Fatal("embedded CT log list has no operators")
	}
	usable := 0
	for _, op := range ll.Operators {
		for _, log := range op.Logs {
			sum := sha256.Sum256(log.Key)
			if subtle.ConstantTimeCompare(sum[:], log.LogID) != 1 {
				t.Fatalf("embedded log %q key hash does not match LogID", log.Description)
			}
			if log.State != nil && log.State.LogStatus() == loglist3.UsableLogStatus {
				usable++
			}
		}
		for _, log := range op.TiledLogs {
			sum := sha256.Sum256(log.Key)
			if subtle.ConstantTimeCompare(sum[:], log.LogID) != 1 {
				t.Fatalf("embedded tiled log %q key hash does not match LogID", log.Description)
			}
			if log.State != nil && log.State.LogStatus() == loglist3.UsableLogStatus {
				usable++
			}
		}
	}
	if usable == 0 {
		t.Fatal("embedded CT log list has zero usable logs")
	}
	if mock.calls != 0 {
		t.Fatalf("offline checker made %d HTTP calls, want 0", mock.calls)
	}
}

func TestOfflineCheckerVerifiesSCTLookupAgainstEmbeddedList(t *testing.T) {
	checker := tlsct.NewOfflineChecker()
	mock := &mockRoundTripper{
		handler: func(*http.Request) (*http.Response, error) {
			t.Error("offline checker must not fetch CT log list over HTTP")
			return nil, context.Canceled
		},
	}
	checker.SetLogListHTTP(&http.Client{Transport: mock})

	cert := selfSignedCert(t)
	ll, err := tlsct.LoadLogList(t.Context(), checker)
	if err != nil {
		t.Fatalf("LoadLogList: %v", err)
	}
	logID := firstUsableEmbeddedLogID(t, ll, cert.NotAfter)
	rawSCT := syntheticSCTBytes(t, logID, time.Now().Add(-time.Minute))

	state := &tls.ConnectionState{
		PeerCertificates:            []*x509.Certificate{cert},
		SignedCertificateTimestamps: [][]byte{rawSCT},
	}
	err = checker.CheckTLSState(t.Context(), "example.com", state)
	if err == nil {
		t.Fatal("expected synthetic SCT signature verification failure")
	}
	for _, unexpected := range []string{"no SCTs", "load CT log list", "not found in the CT log list", "is retired", "not prod"} {
		if strings.Contains(err.Error(), unexpected) {
			t.Fatalf("offline CheckTLSState failed before signature verification: %v", err)
		}
	}
	if mock.calls != 0 {
		t.Fatalf("offline checker made %d HTTP calls, want 0", mock.calls)
	}
}

func TestOfflineCTEnforcesSCTOnPublicHostWithoutNetwork(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ll, err := tlsct.LoadLogList(t.Context(), tlsct.NewOfflineChecker())
		if err != nil {
			t.Fatalf("LoadLogList: %v", err)
		}

		for _, tc := range []struct {
			name    string
			withSCT bool
			wantSub string
		}{
			{"missing_sct", false, "no SCTs"},
			{"embedded_log_lookup_in_handshake", true, "no valid SCTs"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := authority.NewTLSServerForHost(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					t.Error("request reached server despite CT failure under CTOffline")
					w.WriteHeader(http.StatusOK)
				}), "example.com")
				if tc.withSCT {
					logID := firstUsableEmbeddedLogID(t, ll, srv.Certificate().NotAfter)
					rawSCT := syntheticSCTBytes(t, logID, time.Now().Add(-time.Minute))
					srv.TLS.Certificates[0].SignedCertificateTimestamps = [][]byte{rawSCT}
				}

				base := tlsct.NewPooledTransport()
				dial := base.DialContext
				base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dial(ctx, network, srv.Listener.Addr().String())
				}
				client := tlsct.NewHTTPClientWithTransport(5*time.Second, base, tlsct.CTOffline)
				defer client.CloseIdleConnections()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com/", http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(req)
				if resp != nil {
					resp.Body.Close()
				}
				if err == nil {
					t.Fatal("expected CT verification failure under CTOffline")
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("error = %v, want substring %q", err, tc.wantSub)
				}
				if tc.withSCT {
					for _, bad := range []string{"load CT log list", "not found in the CT log list"} {
						if strings.Contains(err.Error(), bad) {
							t.Fatalf("CTOffline handshake did not use embedded log list: %v", err)
						}
					}
				}
			})
		}
	})
}

func TestOfflineCTEnforcesSCTOnHTTPSProxyTunnel(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		ll, err := tlsct.LoadLogList(t.Context(), tlsct.NewOfflineChecker())
		if err != nil {
			t.Fatalf("LoadLogList: %v", err)
		}

		for _, tc := range []struct {
			name        string
			attachSCT   bool
			wantErrPart string
		}{
			{name: "missing_sct", attachSCT: false, wantErrPart: "no SCTs"},
			{name: "embedded_log_lookup", attachSCT: true, wantErrPart: "no valid SCTs"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var proxyRequests atomic.Int32
				proxy := authority.NewTLSServerForHost(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					proxyRequests.Add(1)
					w.WriteHeader(http.StatusBadGateway)
				}), "proxy.example")
				if tc.attachSCT {
					leaf, parseErr := x509.ParseCertificate(proxy.TLS.Certificates[0].Certificate[0])
					if parseErr != nil {
						t.Fatalf("ParseCertificate: %v", parseErr)
					}
					logID := firstUsableEmbeddedLogID(t, ll, leaf.NotAfter)
					proxy.TLS.Certificates[0].SignedCertificateTimestamps = [][]byte{
						syntheticSCTBytes(t, logID, time.Now().Add(-time.Minute)),
					}
				}

				origin := authority.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					t.Error("origin reached despite proxy CT failure under CTOffline")
					w.WriteHeader(http.StatusOK)
				}))

				fp := sha256.Sum256(origin.Certificate().RawSubjectPublicKeyInfo)
				authorityHost, err := tlsct.HTTPSOriginAuthority(origin.URL)
				if err != nil {
					t.Fatal(err)
				}
				identity, err := tlsct.NewTransportIdentity(authorityHost, hex.EncodeToString(fp[:]))
				if err != nil {
					t.Fatal(err)
				}
				proxyURL, err := url.Parse(proxy.URL)
				if err != nil {
					t.Fatal(err)
				}
				proxyURL.Host = "proxy.example"

				base := tlsct.NewPooledTransport()
				base.Proxy = http.ProxyURL(proxyURL)
				base.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, proxy.Listener.Addr().String())
				}
				client, err := tlsct.NewSPKIPinnedHTTPClientWithTransport(5*time.Second, base, identity, tlsct.CTOffline)
				if err != nil {
					t.Fatalf("NewSPKIPinnedHTTPClientWithTransport: %v", err)
				}
				defer client.CloseIdleConnections()

				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin.URL, http.NoBody)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := client.Do(req)
				if resp != nil {
					resp.Body.Close()
				}
				if err == nil {
					t.Fatal("expected HTTPS proxy CT failure under CTOffline")
				}
				if !strings.Contains(err.Error(), tc.wantErrPart) {
					t.Fatalf("proxy CT error = %v, want substring %q", err, tc.wantErrPart)
				}
				if tlsct.IsOriginTrustFailure(err) {
					t.Fatalf("proxy CT failure misclassified as origin trust failure: %v", err)
				}
				if proxyRequests.Load() != 0 {
					t.Fatalf("proxy handler received %d requests after CT failure, want 0", proxyRequests.Load())
				}
			})
		}
	})
}

func TestOfflineCheckerConcurrentLoadAndCheck(t *testing.T) {
	checker := tlsct.NewOfflineChecker()
	cert := selfSignedCert(t)
	ll, err := tlsct.LoadLogList(t.Context(), checker)
	if err != nil {
		t.Fatalf("LoadLogList: %v", err)
	}
	logID := firstUsableEmbeddedLogID(t, ll, cert.NotAfter)
	rawSCT := syntheticSCTBytes(t, logID, time.Now().Add(-time.Minute))

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			got, loadErr := tlsct.LoadLogList(t.Context(), checker)
			if loadErr != nil || got == nil || len(got.Operators) == 0 {
				t.Errorf("concurrent LoadLogList failed: %v", loadErr)
				return
			}
			state := &tls.ConnectionState{
				PeerCertificates:            []*x509.Certificate{cert},
				SignedCertificateTimestamps: [][]byte{rawSCT},
			}
			checkErr := checker.CheckTLSState(t.Context(), "example.com", state)
			if checkErr == nil || !strings.Contains(checkErr.Error(), "no valid SCTs") {
				t.Errorf("concurrent CheckTLSState = %v, want no valid SCTs", checkErr)
			}
		})
	}
	wg.Wait()
}

func TestInvalidCTModePanics(t *testing.T) {
	cases := []struct {
		name string
		fn   func()
	}{
		{
			name: "ctModeFromOpt",
			fn:   func() { _ = tlsct.CtModeFromOpt(tlsct.CTMode(99)) },
		},
		{
			name: "NewHTTPClientWithBudget",
			fn:   func() { _ = tlsct.NewHTTPClientWithBudget(time.Second, tlsct.NewSocketBudget(1), tlsct.CTMode(99)) },
		},
		{
			name: "NewHTTPClientWithTransport",
			fn: func() {
				_ = tlsct.NewHTTPClientWithTransport(time.Second, tlsct.NewPooledTransport(), tlsct.CTMode(99))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Fatalf("%s: expected panic for invalid CTMode", tc.name)
				}
			}()
			tc.fn()
		})
	}
}
