package integration

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/verify"
)

type publicationTransport struct {
	server *httptest.Server
	replay http.RoundTripper
	github http.RoundTripper
}

func (p publicationTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.github.com" {
		if p.replay == nil {
			return nil, errors.New("unexpected verification request")
		}
		return p.replay.RoundTrip(req)
	}
	u, err := url.Parse(p.server.URL)
	if err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.URL.Host = u.Host
	return p.github.RoundTrip(r)
}

type publicationFixture struct {
	raw     *attestation.RawAttestation
	quote   *attestation.TDXVerifyResult
	binding *attestation.ComposeBindingResult
	policy  attestation.MeasurementPolicy
}

func loadPublication(t *testing.T, env *fixtureEnv) publicationFixture {
	t.Helper()
	raw := loadAllACIRaws(t)[0].raw
	template, err := attestation.ParseGatewayComposeTemplate(raw.GatewayAppCompose)
	if err != nil {
		t.Fatal(err)
	}
	q := attestation.VerifyTDXQuoteOffline(t.Context(), raw.GatewayIntelQuote, fixtureVerificationTime(env))
	if q.ParseErr != nil || q.CertChainErr != nil || q.SignatureErr != nil {
		t.Fatal("invalid gateway quote")
	}
	if err := attestation.VerifyGatewayComposeBinding(raw.GatewayAppCompose, raw.GatewayEventLog, q.MRConfigID); err != nil {
		t.Fatal(err)
	}
	p := venice.DefaultGatewayMeasurementPolicy()
	p.Compose = &attestation.GatewayComposePolicy{TemplateAllow: map[string]struct{}{template.Hash: {}}, LauncherDigestAllow: map[string]struct{}{template.LauncherDigest: {}}, MinCommit: template.Commit}
	return publicationFixture{raw, q, &attestation.ComposeBindingResult{Checked: true}, p}
}

func (f *publicationFixture) check(ctx context.Context, g *attestation.GatewaySources, minimum string) error {
	p := f.policy
	rule := *p.Compose
	rule.MinCommit = minimum
	p.Compose = &rule
	return g.Check(ctx, f.raw.GatewayAppCompose, f.quote, f.binding, p).Err
}

func publicationClient(srv *httptest.Server, replay http.RoundTripper) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	return &http.Client{Transport: publicationTransport{srv, replay, tr}}
}

func confirmAncestor(w http.ResponseWriter, r *http.Request) {
	_, spec, ok := strings.Cut(r.URL.Path, "/compare/")
	base, head, split := strings.Cut(spec, "...")
	if !ok || !split {
		http.NotFound(w, r)
		return
	}
	if base == "refs/heads/main" {
		base = head
	}
	status, distance := "behind", 117
	if base == head {
		status, distance = "identical", 0
	}
	_, _ = fmt.Fprintf(w, `{"status":%q,"base_commit":{"sha":%q},"merge_base_commit":{"sha":%q},"ahead_by":0,"behind_by":%d,"total_commits":0,"commits":[],"files":[]}`, status, base, head, distance)
}

func TestPublicationVerification(t *testing.T) {
	for _, code := range []int{200, 403, 429} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			env := loadFixture(t, "venice_aci")
			f := loadPublication(t, &env)
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if code != 200 {
					w.WriteHeader(code)
					return
				}
				confirmAncestor(w, r)
			}))
			defer srv.Close()
			cfg, cp := veniceReplayConfig(t, extractBaseURL(t, env.entries), false)
			cfg.ProviderGatewayPolicies[cp.Name] = f.policy
			report, err := verify.Run(t.Context(), &verify.Options{Config: cfg, Provider: cp, ProviderName: cp.Name, ModelName: env.manifest.Model, Client: publicationClient(srv, env.client.Transport), Nonce: env.nonce, CapturedE2EE: fixtureE2EEResult(env.manifest.E2EE), VerificationTime: fixtureVerificationTime(&env)})
			if err != nil {
				t.Fatal(err)
			}
			binding := findFactor(t, report, attestation.FactorGWComposeBinding)
			if !binding.Enforced {
				t.Fatal("gateway binding not enforced")
			}
			if code == 200 {
				if calls.Load() != 2 || report.Blocked() || binding.Status != attestation.Pass {
					t.Fatalf("publication calls=%d binding=%v", calls.Load(), binding)
				}
			} else if calls.Load() != 1 || !report.Blocked() || binding.Status != attestation.Fail {
				t.Fatal("publication refusal did not block")
			}
		})
	}
}

func TestPublicationExpiry(t *testing.T) {
	env := loadFixture(t, "venice_aci")
	f := loadPublication(t, &env)
	var calls, code atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if status := int(code.Load()); status != 200 {
			w.WriteHeader(status)
			return
		}
		confirmAncestor(w, r)
	}))
	defer srv.Close()
	synctest.Test(t, func(t *testing.T) {
		g := attestation.NewGatewaySources(t.Context().Done(), publicationClient(srv, nil), false)
		check := func(id string, status, want int, pass bool) {
			t.Helper()
			code.Store(int32(status))
			err := f.check(t.Context(), g, strings.Repeat(id, 40))
			if (err == nil) != pass || int(calls.Load()) != want {
				t.Fatalf("scope %s requests=%d want=%d error=%v", id, calls.Load(), want, err)
			}
		}
		check("1", 200, 2, true)
		check("1", 403, 2, true)
		check("2", 403, 3, false)
		check("2", 200, 3, false)
		check("3", 200, 5, true)
		time.Sleep(time.Minute)
		check("2", 200, 7, true)
		check("4", 429, 8, false)
		check("5", 200, 8, false)
		time.Sleep(time.Minute)
		check("5", 200, 10, true)
		time.Sleep(time.Hour)
		check("1", 200, 12, true)
	})
}

// Check consults Done when the waiter has joined the shared comparison.
type publicationWaiter struct {
	joined chan struct{}
	once   sync.Once
}

func (c *publicationWaiter) Done() <-chan struct{} {
	c.once.Do(func() { close(c.joined) })
	return nil
}

func (*publicationWaiter) Deadline() (time.Time, bool) { return time.Time{}, false }
func (*publicationWaiter) Err() error                  { return nil }
func (*publicationWaiter) Value(any) any               { return nil }

func TestPublicationSharing(t *testing.T) {
	env := loadFixture(t, "venice_aci")
	f := loadPublication(t, &env)
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown=%t", shutdown), func(t *testing.T) {
			var calls atomic.Int32
			started, release := make(chan struct{}), make(chan struct{})
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) == 1 {
					close(started)
					select {
					case <-release:
					case <-r.Context().Done():
						return
					}
				}
				confirmAncestor(w, r)
			}))
			defer srv.Close()
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			owner, stop := context.WithCancel(t.Context())
			defer stop()
			g := attestation.NewGatewaySources(owner.Done(), publicationClient(srv, nil), false)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			minimum := f.policy.Compose.MinCommit
			first := make(chan error, 1)
			go func() { first <- f.check(ctx, g, minimum) }()
			select {
			case <-started:
			case err := <-first:
				t.Fatalf("comparison did not start: %v", err)
			}
			waiter := &publicationWaiter{joined: make(chan struct{})}
			second := make(chan error, 1)
			go func() { second <- f.check(waiter, g, minimum) }()
			select {
			case <-waiter.joined:
			case err := <-second:
				t.Fatalf("did not wait: %v", err)
			}
			cancel()
			if err := <-first; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled caller returned %v", err)
			}
			if err := f.check(t.Context(), g, strings.Repeat("1", 40)); err != nil {
				t.Fatalf("unrelated minimum: %v", err)
			}
			if shutdown {
				stop()
				if err := <-second; err == nil {
					t.Fatal("owner shutdown confirmed a commit")
				}
				if err := f.check(t.Context(), g, minimum); err == nil || calls.Load() != 3 {
					t.Error("shutdown published or retried the interrupted comparison")
				}
				return
			}
			unblock()
			if err := <-second; err != nil {
				t.Fatal(err)
			}
			if err := f.check(t.Context(), g, minimum); err != nil || calls.Load() != 4 {
				t.Errorf("shared requests=%d error=%v", calls.Load(), err)
			}
		})
	}
}
