package proxy

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/registry"
)

func veniceAuthorizationFixture(t *testing.T, format attestation.BackendFormat) (*provider.Provider, provider.AuthorizationKey, *attestation.VerificationReport, string) {
	t.Helper()
	cp := &config.Provider{Name: "venice", BaseURL: "https://example.org:8443", E2EE: true, APIKey: "test", Routes: []config.VeniceRoute{{Model: "chat", Upstream: "example/model", Format: format, Protocol: "v1"}}}
	p, err := registry.New(cp, true, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	route, key, err := resolveRequestRoute(t.Context(), p, "chat")
	if err != nil || route.BaseURL() != cp.BaseURL || key.Authority() != "example.org:8443" || key.EvidenceScope() != key || p.UsesTLSBinding || !p.UsesAuthorization(true) || p.UsesAuthorization(false) {
		t.Fatalf("unexpected Venice route or admission mode: %v", err)
	}
	session, err := e2ee.NewVeniceSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Zero()
	binding := attestation.FactorTEEReportData
	if format == attestation.FormatACI1 {
		binding = attestation.FactorGWReportData
	}
	report := &attestation.VerificationReport{Provider: p.Name, Model: key.Model(), BackendFormat: format, E2EEBindingFactor: binding, Factors: []attestation.FactorResult{{Name: binding, Status: attestation.Pass}}}
	return p, key, report, session.ClientPubKeyHex()
}

func TestVeniceAuthorizationAdmission(t *testing.T) {
	p, key, report, public := veniceAuthorizationFixture(t, attestation.FormatDstack)
	policy := keyPolicyOf(p)
	for _, invalid := range []string{"", "04" + strings.Repeat("00", 64), "04" + strings.Repeat("!", 128), "02" + public[2:]} {
		if _, err := newAuthorization(key, report, invalid, true, false, policy); err == nil || strings.Contains(err.Error(), "!") || strings.Contains(err.Error(), "unsupported authorization key type") {
			t.Errorf("invalid key %q accepted, exposed, or hit unsupported key type: %v", invalid, err)
		}
	}
	if candidate, err := newAuthorization(key, report, public, false, true, policy); err != nil || candidate.signingKey != "" {
		t.Error("unpinned opt-out admission should accept report without storing a signing key")
	}
	pinned := *p
	pinned.UsesTLSBinding = true
	if _, err := newAuthorization(key, report, public, true, true, keyPolicyOf(&pinned)); err == nil {
		t.Error("missing SPKI accepted for pinned route")
	}
	candidate, err := newAuthorization(key, report, public, true, false, policy)
	if err != nil {
		t.Fatal(err)
	}
	report.Factors[0].Status = attestation.Fail
	if _, err := newAuthorization(key, report, public, true, true, policy); err == nil {
		t.Error("force accepted unauthenticated key")
	}
	store := newAuthorizationStore(4, 2, time.Second)
	defer store.close()
	logs := captureAuthorizationDiagnostics(t, store)
	value := loadTestAuthorization(t, store, key, candidate)
	if value.usesTLSBinding || value.identity.Authority() != "" || diagnosticFields(t, authorizationIdentityDiagnostics(value))["authority"] != key.Authority() || strings.Contains(logs.String(), "spki=") {
		t.Fatal("incorrect key-only diagnostics")
	}
	s := &Server{authorizations: store}
	other, err := provider.NewResolvedRoute("https://other.example", "")
	if err != nil {
		t.Fatal(err)
	}
	original := p.StaticRoute
	p.StaticRoute = other
	if got, _, err := s.loadAuthorization(t.Context(), p, original, key); err == nil || got != nil {
		t.Error("other authority acquired encrypted authorization")
	}
}

func TestVeniceAuthorizationLifetime(t *testing.T) {
	for _, tc := range []struct {
		name       string
		format     attestation.BackendFormat
		ttl, limit time.Duration
	}{
		{"dstack", attestation.FormatDstack, 0, time.Hour},
		{"earlier", attestation.FormatACI1, time.Minute, time.Minute},
		{"later", attestation.FormatACI1, 2 * time.Hour, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, key, report, public := veniceAuthorizationFixture(t, tc.format)
			start := time.Unix(1800000000, 0)
			now := start
			store := newAuthorizationStore(4, 2, time.Second)
			defer store.close()
			store.now = func() time.Time { return now }
			if tc.format == attestation.FormatACI1 {
				report.ACI = &attestation.ACIReportState{KeysetNotAfter: start.Add(tc.ttl).Unix()}
			}
			candidate, err := newAuthorization(key, report, public, true, false, keyPolicyOf(p))
			if err != nil {
				t.Fatal(err)
			}
			first := loadTestAuthorization(t, store, key, candidate)
			other, err := p.StaticRoute.AuthorizationKey(p, "other")
			if err != nil || store.has(other) {
				t.Fatal("authorization reused across models")
			}
			now = start.Add(tc.limit - time.Nanosecond)
			if !store.has(key) || len(store.snapshots()) != 1 {
				t.Fatal("early expiry")
			}
			now = start.Add(tc.limit)
			if _, ok := store.reportSnapshot(key); ok || len(store.snapshots()) != 0 || store.has(key) {
				t.Fatal("expired authorization visible")
			}
			if tc.format == attestation.FormatACI1 {
				report.ACI = &attestation.ACIReportState{KeysetNotAfter: now.Add(time.Minute).Unix()}
			}
			next, err := newAuthorization(key, report, public, true, false, keyPolicyOf(p))
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					got, _, err := store.load(t.Context(), key, nil, nil, func(context.Context) (authorizationVerification, error) {
						calls.Add(1)
						return authorizationVerification{candidate: next}, nil
					})
					if err != nil || got == nil || got.generation == first.generation {
						t.Error("expired authorization did not refresh")
					}
				})
			}
			wg.Wait()
			if calls.Load() != 1 || store.deleteGeneration(key, first.generation) || !store.has(key) {
				t.Fatal("refresh or delayed invalidation affected replacement")
			}
		})
	}
}

func TestVeniceV1DoesNotClassifyKeyRejections(t *testing.T) {
	p, _, _, _ := veniceAuthorizationFixture(t, attestation.FormatDstack)
	for _, body := range []string{cloudStaleKeyBody, `{"error":{"code":"e2ee_attestation_stale"}}`} {
		reader := strings.NewReader(body)
		resp := &http.Response{StatusCode: http.StatusMisdirectedRequest, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(reader)}
		rejected, err := provider.KeyRejection(resp, p, p.ChatPath)
		if err != nil || rejected || reader.Len() != len(body) {
			t.Fatal("v1 interpreted a different protocol rejection")
		}
	}
}

func TestCompatibilityKeyCustodyRefusal(t *testing.T) {
	p, key, report, public := veniceAuthorizationFixture(t, attestation.FormatACI1)
	report.ACI = &attestation.ACIReportState{
		Compatibility:  true,
		KeysetNotAfter: time.Now().Add(time.Hour).Unix(),
	}
	report.Factors = append(report.Factors, attestation.FactorResult{Name: attestation.FactorACIKeyCustody, Status: attestation.Fail})
	if candidate, err := newAuthorization(key, report, public, true, false, keyPolicyOf(p)); err == nil || candidate != nil {
		t.Error("authorized an unclassified custody failure")
	}
	if candidate, err := newAuthorization(key, report, public, true, true, keyPolicyOf(p)); err == nil || candidate != nil {
		t.Error("force authorized an unclassified custody failure")
	}
}

func TestSealedRelayAuthorization(t *testing.T) {
	p, v1, report, legacy := veniceAuthorizationFixture(t, attestation.FormatDstack)
	p.NearV4RelayModel = func(string) string { return "org/model" }
	_, key, err := resolveRequestRoute(t.Context(), p, "chat")
	if err != nil || !key.UsesNearV4() || key == v1 || key.SingleflightKey() == v1.SingleflightKey() {
		t.Fatal("shared authorization across protocols")
	}
	const public = "89154a43a47684742c3d1753252bb6f49f61da9d8c84fc9b1def2df130cb2d93"
	policy := keyPolicyOf(p)
	if _, err := newAuthorization(key, report, public, true, false, policy); err == nil {
		t.Fatal("accepted v1 evidence")
	}
	report.BackendFormat = attestation.FormatNear
	if _, err := newAuthorization(key, report, legacy, true, false, policy); err == nil {
		t.Fatal("accepted v1 key")
	}
	if _, err := newAuthorization(v1, report, legacy, true, false, policy); err == nil {
		t.Fatal("accepted sealed evidence on v1")
	}
	a, err := newAuthorization(key, report, public, true, false, policy)
	if err != nil || a.usesTLSBinding || a.identity.Authority() != "" {
		t.Fatal("invalid sealed authorization")
	}
	replica := report.Clone()
	replica.Factors[0].Status = attestation.Fail
	if err := report.MergeReplica("second", replica); err != nil {
		t.Fatal(err)
	}
	if _, err := newAuthorization(key, report, public, true, true, policy); err == nil {
		t.Fatal("accepted failing replica key binding")
	}
}
