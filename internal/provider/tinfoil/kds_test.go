package tinfoil_test

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
	sevabi "github.com/google/go-sev-guest/abi"
	"github.com/google/go-sev-guest/kds"
	"github.com/google/go-sev-guest/verify/testdata"
	"github.com/google/go-sev-guest/verify/trust"
)

// retryAttempts is the RetryTransport attempt count in the unavailable_retry
// case.
const retryAttempts = 2

func TestTinfoilKDS(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, authority *testtls.Authority) {
		t.Helper()
		for _, mode := range []string{"valid", "report_signature", "certificate_signature", "not_found", "unavailable", "redirect", "oversized", "tls12", "unknown_chain", "foreign_host", "invalid_vcek_url", "unavailable_retry"} {
			t.Run(mode, func(t *testing.T) {
				raw, cert := append([]byte(nil), testdata.AttestationBytes...), append([]byte(nil), testdata.VcekBytes...)
				if mode == "report_signature" {
					raw[0x2a0] ^= 1
				}
				if mode == "certificate_signature" {
					cert[len(cert)-1] ^= 1
				}
				parsed, err := sevabi.ReportToProto(raw)
				if err != nil {
					t.Fatal(err)
				}
				target := kds.VCEKCertURL("Milan", parsed.GetChipId(), kds.TCBVersion(parsed.GetReportedTcb()))
				var calls atomic.Int32
				server := authority.NewTLSServerWithConfig(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.TLS.Version != tls.VersionTLS13 || r.ProtoMajor != 2 {
						t.Error("KDS requires TLS 1.3 and HTTP/2 negotiation")
					}
					if "https://kdsintf.amd.com"+r.URL.RequestURI() != target {
						t.Error("KDS changed the requested certificate")
					}
					switch mode {
					case "not_found":
						w.WriteHeader(http.StatusNotFound)
					case "unavailable", "unavailable_retry":
						w.WriteHeader(http.StatusServiceUnavailable)
					case "redirect":
						http.Redirect(w, r, "https://kdsintf.amd.com/", http.StatusFound)
					case "oversized":
						_, _ = w.Write([]byte(strings.Repeat("x", (256<<10)+1)))
					default:
						_, _ = w.Write(cert)
					}
				}), func(server *httptest.Server) {
					if mode == "tls12" {
						server.TLS.MinVersion = tls.VersionTLS12
						server.TLS.MaxVersion = tls.VersionTLS12
					}
				})
				client := tlsct.NewHTTPClient(30*time.Second, tlsct.CTLive)
				defer client.CloseIdleConnections()
				local, err := url.Parse(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				client.Transport = &kdsTestTransport{t: t, base: client.Transport, local: local}
				if mode == "unavailable_retry" {
					// The shared attestation client retries a 5xx in RetryTransport
					// and returns a transport error, not the proxy status.
					client.Transport = &config.RetryTransport{Base: client.Transport, MaxAttempts: retryAttempts, MaxDelay: time.Millisecond}
				}

				getter := tinfoil.NewSEVCertGetter(client)
				refused := refusedKDSURL(mode, target)
				var substitute *urlSubstituteGetter
				if refused != "" {
					substitute = &urlSubstituteGetter{base: getter, from: target, to: refused}
					getter = substitute
				}
				var wg sync.WaitGroup
				for range 8 {
					wg.Go(func() {
						result := attestation.VerifySEVReportOnline(t.Context(), raw, getter)
						checkKDSResult(t, mode, refused != "", result)
						checkProxyStatus(t, mode, result)
					})
				}
				wg.Wait()
				if wantCalls := wantKDSRequests(mode, refused != ""); calls.Load() != wantCalls {
					t.Errorf("certificate requests=%d; want %d with no chain download or source fallback", calls.Load(), wantCalls)
				}
				if substitute != nil && !substitute.called.Load() {
					t.Errorf("Tinfoil getter never received %s; the result did not come from its refusal", refused)
				}
			})
		}
	})
}

func TestTinfoilKDSEmbeddedChains(t *testing.T) {
	getter := tinfoil.NewSEVCertGetter(nil) // Embedded chains must not require a client.
	for _, product := range []string{"Milan", "Genoa", "Turin"} {
		target := "https://kdsintf.amd.com/vcek/v1/" + product + "/cert_chain"
		a, err := getter.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		b, err := getter.Get(target)
		if err != nil {
			t.Fatal(err)
		}
		a[0] ^= 1
		if subtle.ConstantTimeCompare(a, b) == 1 {
			t.Fatal("embedded chain aliases returned storage")
		}
	}
	for _, target := range []string{
		"https://other.example/vcek/v1/Genoa/cert_chain",
		"https://user@kdsintf.amd.com/vcek/v1/Genoa/cert_chain",
		"https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain?unexpected=1",
		"https://kdsintf.amd.com/vcek/v1/Unknown/cert_chain",
		"https://kdsintf.amd.com/vlek/v1/Genoa/cert_chain",
		"https://kdsintf.amd.com/vcek/v1/Genoa/invalid",
		"https://kdsintf.amd.com/vcek/v1/Milan/invalid",
		"https://other.example/vcek/v1/Milan/0a?blSPL=1",
		"https://kdsintf.amd.com/vcek/v1/Milan/%zz",
	} {
		_, err := getter.Get(target)
		if _, ok := errors.AsType[*attestation.SEVCertURLError](err); !ok {
			t.Errorf("unsupported URL %s: error %v is not a refused URL error", target, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := trust.GetWith(ctx, getter, "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain")
	if _, refused := errors.AsType[*attestation.SEVCertURLError](err); err == nil || refused {
		t.Errorf("cancellation error %v; want a retrieval error, not a refused URL", err)
	}
}

// checkKDSResult asserts the verification class that a TestTinfoilKDS mode
// requires. refused is true when the getter refuses the VCEK URL.
func checkKDSResult(t *testing.T, mode string, refused bool, result *attestation.SEVVerifyResult) {
	t.Helper()
	switch mode {
	case "valid":
		if !result.OnlineVerified || result.FetchErr != nil || result.CertChainErr != nil || result.SignatureErr != nil {
			t.Errorf("verified=%v fetch=%v chain=%v signature=%v", result.OnlineVerified, result.FetchErr, result.CertChainErr, result.SignatureErr)
		}
	case "report_signature", "certificate_signature", "not_found", "unknown_chain", "foreign_host", "invalid_vcek_url":
		// A 4xx for a VCEK URL built from the report rejects the evidence.
		// A URL that the getter refuses without a request is the same case.
		if result.OnlineVerified || result.FetchErr != nil || result.CertChainErr == nil || result.SignatureErr == nil {
			t.Errorf("invalid evidence: verified=%v fetch=%v chain=%v signature=%v", result.OnlineVerified, result.FetchErr, result.CertChainErr, result.SignatureErr)
		}
		if _, ok := errors.AsType[*attestation.SEVCertURLError](result.CertChainErr); refused && !ok {
			t.Errorf("chain error %v does not carry the refused URL error", result.CertChainErr)
		}
	default:
		// The getter rejected the response, so no certificate was retrieved.
		if result.OnlineVerified || result.FetchErr == nil || result.CertChainErr != nil || result.SignatureErr != nil {
			t.Errorf("failed retrieval: verified=%v fetch=%v chain=%v signature=%v", result.OnlineVerified, result.FetchErr, result.CertChainErr, result.SignatureErr)
		}
	}
}

// wantKDSRequests returns the number of proxy requests that eight
// verifications in a TestTinfoilKDS mode send.
func wantKDSRequests(mode string, refused bool) int32 {
	if mode == "tls12" || refused {
		return 0
	}
	if mode == "unavailable_retry" {
		return 8 * retryAttempts
	}
	return 8
}

// refusedKDSURL returns, for a refusal mode, a URL that the Tinfoil getter
// refuses without a request. Report fields select the path and query of the
// VCEK URL, so unknown_chain and invalid_vcek_url stand for a report that
// selects such a URL. go-sev-guest always uses the AMD KDS host, so
// foreign_host stands for a change in go-sev-guest or teep.
func refusedKDSURL(mode, vcekURL string) string {
	switch mode {
	case "unknown_chain":
		return "https://kdsintf.amd.com/vcek/v1/Unknown/cert_chain"
	case "foreign_host":
		return strings.Replace(vcekURL, "kdsintf.amd.com", "other.example", 1)
	case "invalid_vcek_url":
		return "https://kdsintf.amd.com/vcek/v1/Milan/invalid"
	}
	return ""
}

// urlSubstituteGetter sends the URL to in place of the URL from, and sends
// every other URL unchanged. go-sev-guest requests the VCEK URL in every
// verification, and can take the product chain from its process-wide cache
// without a request. The substitution therefore uses the VCEK request, and
// called records that the substituted URL reached the base getter.
type urlSubstituteGetter struct {
	base     trust.HTTPSGetter
	from, to string
	called   atomic.Bool
}

func (g *urlSubstituteGetter) Get(target string) ([]byte, error) {
	return g.GetContext(context.Background(), target)
}

func (g *urlSubstituteGetter) GetContext(ctx context.Context, target string) ([]byte, error) {
	if target == g.from {
		g.called.Store(true)
		target = g.to
	}
	return trust.GetWith(ctx, g.base, target)
}

// Only the network destination changes; TLS and certificate verification use
// the production client and the isolated local system trust root.
type kdsTestTransport struct {
	t     *testing.T
	base  http.RoundTripper
	local *url.URL
}

func (tr *kdsTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "kds-proxy.tinfoil.sh" {
		tr.t.Errorf("unexpected KDS destination %s", req.URL.Host)
	}
	clone := req.Clone(req.Context())
	clone.URL.Host = tr.local.Host
	return tr.base.RoundTrip(clone)
}
func (tr *kdsTestTransport) CloseIdleConnections() {
	if c, ok := tr.base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// checkProxyStatus asserts that the Tinfoil getter returns the proxy's HTTP
// status as the typed status error, so verification can classify it.
func checkProxyStatus(t *testing.T, mode string, result *attestation.SEVVerifyResult) {
	t.Helper()
	var want int
	err := result.CertChainErr
	switch mode {
	case "not_found":
		want = http.StatusNotFound
	case "unavailable":
		want, err = http.StatusServiceUnavailable, result.FetchErr
	case "unavailable_retry":
		// RetryTransport consumes each 5xx and returns a transport error, so
		// no status error reaches verification. The class stays FetchErr.
		if result.FetchErr == nil {
			t.Error("no retrieval error; want the RetryTransport error for HTTP 503")
			return
		}
		if _, ok := errors.AsType[*attestation.SEVCertStatusError](result.FetchErr); ok || !strings.Contains(result.FetchErr.Error(), "HTTP 503 from kds-proxy.tinfoil.sh") {
			t.Errorf("retrieval error %v; want the RetryTransport error for HTTP 503", result.FetchErr)
		}
		return
	default:
		return
	}
	var statusErr *attestation.SEVCertStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != want {
		t.Errorf("error %v does not carry proxy HTTP status %d", err, want)
	}
}
