package proxy

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func veniceStoreServer(t *testing.T, origin string, format attestation.BackendFormat, enforce bool) (*Server, *provider.Provider, *authorization) {
	t.Helper()
	cp := &config.Provider{Name: "venice", BaseURL: origin, E2EE: true, APIKey: "test", Routes: []config.VeniceRoute{{Model: "model", Upstream: "test/model", Format: format, Protocol: "v1"}}}
	s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{cp.Name: cp}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	p := s.providers[cp.Name]
	_, key, err := resolveRequestRoute(t.Context(), p, "model")
	if err != nil {
		t.Fatal(err)
	}
	binding := attestation.FactorTEEReportData
	if format == attestation.FormatACI1 {
		binding = attestation.FactorGWReportData
	}
	report := &attestation.VerificationReport{Provider: p.Name, Model: key.Model(), BackendFormat: format, E2EEBindingFactor: binding, Factors: []attestation.FactorResult{{Name: binding, Status: attestation.Pass}, {Name: attestation.FactorE2EEUsable, Status: attestation.Skip, Deferred: true, Enforced: enforce}}}
	if format == attestation.FormatACI1 {
		report.ACI = &attestation.ACIReportState{
			KeysetNotAfter: time.Now().Add(time.Hour).Unix(),
			Compatibility:  true,
		}
		report.Factors = append(report.Factors, attestation.FactorResult{Name: attestation.FactorACIKeyCustody, Status: attestation.Pass, Enforced: true})
		for _, name := range []string{attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
			report.Factors = append(report.Factors, attestation.FactorResult{Name: name, Status: attestation.Skip})
		}
	}
	session, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	candidate, err := newAuthorization(key, report, session.ClientPubKeyHex(), true, false, keyPolicyOf(p))
	if err != nil {
		t.Fatal(err)
	}
	return s, p, loadTestAuthorization(t, s.authorizations, key, candidate)
}

func veniceStoreChat(ctx context.Context, s *Server, stream bool) (int, bool) {
	body := strings.Replace(publicationTestBody, `"model":"model"`, `"model":"venice:model"`, 1)
	if !stream {
		body = strings.Replace(body, `"stream":true`, `"stream":false`, 1)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := newInferenceRecorder()
	confirmed := false
	s.endpointHandler(&chatEndpoint, func(o inferenceObservation) { confirmed = o.e2eeConfirmed && o.report != nil })(w, req)
	return w.Code, confirmed
}

func TestVeniceStoreDispatch(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		for _, format := range []attestation.BackendFormat{attestation.FormatDstack, attestation.FormatACI1} {
			t.Run(string(format), func(t *testing.T) {
				u := &publicationUpstream{decrypt: true}
				ts := a.NewTLSServer(t, u)
				s, p, first := veniceStoreServer(t, ts.URL, format, true)
				var wg sync.WaitGroup
				for i := range 6 {
					wg.Go(func() {
						code, ok := veniceStoreChat(t.Context(), s, i%2 == 0)
						if code != http.StatusOK || !ok {
							t.Errorf("status=%d confirmation=%v", code, ok)
						}
					})
				}
				wg.Wait()
				stats := s.stats.getModelStats(p.Name, first.key.Model()+"@"+first.key.Authority()).exchange.snapshot()
				var want exchangeCounts
				if format == attestation.FormatACI1 {
					want.AllowedFailures = 6
				}
				for _, name := range []string{attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
					if stats[name] != want {
						t.Errorf("%s = %+v, want %+v", name, stats[name], want)
					}
				}
				for _, used := range u.modelKeys() {
					if subtle.ConstantTimeCompare([]byte(used), []byte(first.signingKey)) != 1 {
						t.Fatal("wrong model key sent")
					}
				}
				if len(u.modelKeys()) != 6 {
					t.Fatal("wrong number of encrypted requests")
				}
				value, ok := s.authorizations.acquire(first.key)
				if !ok || value.generation != first.generation || value.report.Factors[1].Status != attestation.Pass {
					t.Error("response did not confirm the used generation")
				}
				if len(s.pinnedUpstreams.entries) != 0 {
					t.Error("unexpected pinned client")
				}
				for _, tc := range []struct {
					method, path string
					want         int
				}{
					{http.MethodGet, "/v1/tee/report?provider=venice&model=model", 200},
					{http.MethodGet, "/v1/tee/report?provider=venice&model=model&authority=" + first.key.Authority(), 400},
					{http.MethodPost, "/explore/attest", 200},
				} {
					req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"model":"venice:model"}`))
					req.Header.Set("Content-Type", "application/json")
					w := httptest.NewRecorder()
					s.ServeHTTP(w, req)
					if w.Code != tc.want {
						t.Errorf("path=%s status=%d", tc.path, w.Code)
					}
				}
				if len(u.modelKeys()) != 6 {
					t.Error("lookup contacted upstream")
				}
			})
		}
	})
}

func TestVeniceStoreFailure(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		for _, tc := range []struct {
			name   string
			status int
			retain bool
		}{
			{"redirect", 307, true}, {"stale", 421, true}, {"unchecked", 201, false}, {"plaintext", 200, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var calls atomic.Int32
				u := &publicationUpstream{}
				ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if tc.status == 200 {
						u.ServeHTTP(w, r)
						return
					}
					w.Header().Set("Location", "/other")
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(tc.status)
					_, _ = w.Write([]byte(cloudStaleKeyBody))
				}))
				s, _, first := veniceStoreServer(t, ts.URL, attestation.FormatDstack, true)
				code, ok := veniceStoreChat(t.Context(), s, false)
				if code < 400 || ok || calls.Load() != 1 || s.authorizations.has(first.key) != tc.retain {
					t.Errorf("status=%d confirmed=%v sends=%d retained=%v", code, ok, calls.Load(), s.authorizations.has(first.key))
				}
			})
		}
	})
}

func TestVeniceStoreDialFailure(t *testing.T) {
	s, p, first := veniceStoreServer(t, "https://venice.example", attestation.FormatDstack, true)
	var dials atomic.Int32
	base := newUpstreamTransport()
	base.Proxy = nil
	base.DialContext = func(_ context.Context, network, _ string) (net.Conn, error) {
		dials.Add(1)
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
	}
	s.upstreamClient.CloseIdleConnections()
	s.upstreamClient = tlsct.NewHTTPClientWithTransport(0, base, tlsct.CTLive)
	encryptor := p.Encryptor
	p.Encryptor = &recordingEncryptor{}
	if code, confirmed := veniceStoreChat(t.Context(), s, true); code != http.StatusBadGateway || confirmed || dials.Load() != 0 {
		t.Fatal("request without encryption session reached dial or confirmed encryption")
	}
	p.Encryptor = encryptor
	code, ok := veniceStoreChat(t.Context(), s, true)
	if code != http.StatusBadGateway || ok || dials.Load() != 1 || !s.authorizations.has(first.key) {
		t.Errorf("status=%d confirmation=%v dials=%d", code, ok, dials.Load())
	}
}

func TestVeniceStoreLateFailure(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		ready, release := make(chan struct{}), make(chan struct{})
		var calls atomic.Int32
		ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				close(ready)
			}
			<-release
			w.WriteHeader(http.StatusCreated)
		}))
		s, _, first := veniceStoreServer(t, ts.URL, attestation.FormatDstack, true)
		done := make(chan bool, 1)
		go func() {
			code, confirmed := veniceStoreChat(t.Context(), s, false)
			done <- code == http.StatusBadGateway && !confirmed
		}()
		select {
		case <-ready:
		case <-done:
			close(release)
			t.Fatal("request failed before reaching upstream")
		}
		s.authorizations.invalidate(first.key)
		next := loadTestAuthorization(t, s.authorizations, first.key, first)
		close(release)
		if !<-done || calls.Load() != 1 {
			t.Fatal("late unchecked success accepted or retried")
		}
		current, ok := s.authorizations.acquire(first.key)
		if !ok || current.generation != next.generation {
			t.Fatal("late failure removed replacement")
		}
		if _, blocked := s.negCache.ActiveInfo(first.key.ProviderName(), first.key.EvidenceScope().SingleflightKey()); blocked {
			t.Fatal("late failure set a cooldown")
		}
	})
}

// Identical model and authority strings can select different evidence after
// restart. A verification that started under the previous policy belongs to
// the previous server, including when it finishes after the new publication.
func TestVeniceStoreRestart(t *testing.T) {
	const origin = "https://venice.example"
	for _, mode := range []string{"warm", "in flight", "withdrawn", "expired admission"} {
		t.Run(mode, func(t *testing.T) {
			original, _, old := veniceStoreServer(t, origin, attestation.FormatDstack, true)
			store := original.authorizations
			ready, release := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			if mode != "warm" {
				store.invalidate(old.key)
				now := time.Now().Truncate(time.Second)
				var admission attestation.AdmissionTime
				if mode == "expired admission" {
					admission = testNRASAdmission(t, now)
					store.now = func() time.Time { return now.Add(time.Hour + 10*time.Second) }
				}
				go func() {
					_, _, err := store.load(t.Context(), old.key, nil, nil, func(context.Context) (authorizationVerification, error) {
						close(ready)
						<-release
						return authorizationVerification{candidate: old, admission: admission}, nil
					})
					done <- err
				}()
				select {
				case <-ready:
				case <-done:
					close(release)
					t.Fatal("verification did not start")
				}
			}
			replacement, _, current := veniceStoreServer(t, origin, attestation.FormatACI1, true)
			if mode == "withdrawn" {
				store.invalidate(old.key)
			}
			close(release)
			if mode != "warm" {
				err := <-done
				if (err == nil) != (mode == "in flight") {
					t.Fatalf("unexpected verification outcome: %v", err)
				}
			}
			if old.key != current.key || store.has(old.key) != (mode == "warm" || mode == "in flight") {
				t.Error("unexpected prior authorization state")
			}
			got, ok := replacement.authorizations.acquire(old.key)
			if !ok || got.report.BackendFormat != attestation.FormatACI1 || subtle.ConstantTimeCompare([]byte(got.signingKey), []byte(current.signingKey)) != 1 {
				t.Fatal("prior policy affected new authorization")
			}
		})
	}
}

func TestVeniceAttestationCooldown(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		for _, encrypted := range []bool{true, false} {
			t.Run(map[bool]string{true: "authorization", false: "report"}[encrypted], func(t *testing.T) {
				var limited, other, unexpected atomic.Int32
				ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method != http.MethodGet || r.URL.Path != "/api/v1/tee/attestation" {
						unexpected.Add(1)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					switch r.URL.Query().Get("model") {
					case "model":
						limited.Add(1)
						w.Header().Set("Retry-After", "52")
					case "other":
						other.Add(1)
						w.Header().Add("Retry-After", "42")
						w.Header().Add("Retry-After", "45")
					default:
						unexpected.Add(1)
					}
					w.WriteHeader(http.StatusTooManyRequests)
				}))
				cp := &config.Provider{Name: "venice", BaseURL: ts.URL, E2EE: encrypted, APIKey: "test"}
				for _, model := range []string{"model", "other"} {
					cp.Routes = append(cp.Routes, config.VeniceRoute{Model: model, Upstream: "test/" + model, Format: attestation.FormatDstack, Protocol: "v1"})
				}
				s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{cp.Name: cp}})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				p := s.providers[cp.Name]
				check := func(model string, want time.Duration) {
					_, key, err := resolveRequestRoute(t.Context(), p, model)
					if err != nil {
						t.Fatal(err)
					}
					info, ok := s.negCache.ActiveInfo(p.Name, key.EvidenceScope().SingleflightKey())
					if !ok || info.TTL != want {
						t.Errorf("model %s cooldown %+v, want %v", model, info, want)
					}
				}
				var wg sync.WaitGroup
				for range 6 {
					wg.Go(func() {
						if code, ok := veniceStoreChat(t.Context(), s, false); ok || (code != 502 && code != 503) {
							t.Errorf("unexpected inference status %d, confirmation %t", code, ok)
						}
					})
				}
				wg.Wait()
				check("model", 52*time.Second)
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/chat/completions", strings.NewReader(strings.Replace(publicationTestBody, `"model":"model"`, `"model":"venice:other"`, 1)))
				req.Header.Set("Content-Type", "application/json")
				w := newInferenceRecorder()
				s.endpointHandler(&chatEndpoint, nil)(w, req)
				if w.Code != http.StatusBadGateway {
					t.Errorf("independent model status %d", w.Code)
				}
				check("other", negativeCacheTTL)
				if limited.Load() != 1 || other.Load() != 1 || unexpected.Load() != 0 {
					t.Errorf("requests limited=%d other=%d unexpected=%d", limited.Load(), other.Load(), unexpected.Load())
				}
			})
		}
	})
}

func TestACICompatibilityReportCache(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		var calls atomic.Int32
		ts := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || r.URL.Path != "/api/v1/chat/completions" {
				t.Error("unexpected lookup")
			}
			w.Header().Set("Content-Type", "application/json")
			if calls.Add(1) == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
		}))
		cp := &config.Provider{Name: "venice", BaseURL: ts.URL, APIKey: "test", E2EE: false, Routes: []config.VeniceRoute{{Model: "model", Upstream: "test/model", Format: attestation.FormatACI1, Protocol: "v1"}}}
		s, err := New(&config.Config{Offline: true, Providers: map[string]*config.Provider{cp.Name: cp}})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		p := s.providers[cp.Name]
		_, key, err := resolveRequestRoute(t.Context(), p, "model")
		if err != nil {
			t.Fatal(err)
		}
		report := &attestation.VerificationReport{Provider: cp.Name, Model: "model", BackendFormat: attestation.FormatACI1, ACI: &attestation.ACIReportState{Compatibility: true, KeysetNotAfter: time.Now().Add(time.Hour).Unix()}}
		for _, name := range []string{attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
			report.Factors = append(report.Factors, attestation.FactorResult{Name: name, Status: attestation.Skip})
		}
		candidate, err := newAuthorization(key, report, "", false, false, keyPolicyOf(p))
		if err != nil {
			t.Fatal(err)
		}
		loadTestAuthorization(t, s.authorizations, key, candidate)
		for i := range 2 {
			code, confirmed := veniceStoreChat(t.Context(), s, false)
			if confirmed || (i == 0 && code < 400) || (i == 1 && code != 200) || calls.Load() != int32(i+1) {
				t.Fatalf("attempt %d status=%d calls=%d", i, code, calls.Load())
			}
			counts := s.stats.getModelStats(cp.Name, key.Model()+"@"+key.Authority()).exchange.snapshot()
			for _, f := range report.Factors {
				if counts[f.Name] != (exchangeCounts{AllowedFailures: int64(i)}) || f.Status != attestation.Skip {
					t.Errorf("attempt %d: %s = %+v, status %v", i, f.Name, counts[f.Name], f.Status)
				}
			}
		}
	})
}
