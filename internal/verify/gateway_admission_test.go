package verify

import (
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func TestACIGatewayProbeAdmission(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		testProbeAdmission(t, a, "../integration/testdata/current/nanogpt_aci", "https://nano-gpt.com", "/api", "/api/v1/chat/completions", attestation.FormatACI1, attestation.FactorACIKeysetBinding)
	})
}
func TestChutesProbeAdmission(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		testProbeAdmission(t, a, copyChutesCapture(t, true), "https://api.chutes.ai", "", "/e2e/invoke", attestation.FormatChutes, attestation.FactorNonceMatch)
	})
}

func testProbeAdmission(t *testing.T, a *testtls.Authority, fixture, origin, base, path string, format attestation.BackendFormat, required string) {
	t.Helper()
	for _, strict := range []bool{false, true} {
		m, entries, err := capture.Load(fixture)
		if err != nil {
			t.Fatal(err)
		}
		nonce, err := attestation.ParseNonce(m.NonceHex)
		if err != nil {
			t.Fatal(err)
		}
		var posts atomic.Int32
		server := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
			if r.Method != http.MethodPost || r.URL.Path != path {
				t.Error("unexpected probe request")
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		for i := range entries {
			entries[i].URL = strings.Replace(entries[i].URL, origin, server.URL, 1)
		}
		cp := &config.Provider{Name: m.Provider, BaseURL: server.URL + base, APIKey: "test", E2EE: true}
		cfg := &config.Config{Providers: map[string]*config.Provider{cp.Name: cp}}
		if strict {
			cfg.AllowFail = slices.DeleteFunc(config.MergedAllowFail(cp.Name, format, cfg, false), func(name string) bool { return name == required })
		}
		client := &http.Client{Transport: capture.NewReplayTransport(entries)}
		report, err := Run(t.Context(), &Options{Config: cfg, Provider: cp, ProviderName: cp.Name, ModelName: m.Model, Nonce: nonce, Client: client, MetadataClient: client, VerificationTime: m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)})
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if strict {
			if posts.Load() != 0 || !slices.ContainsFunc(report.BlockedFactors(), func(f attestation.FactorResult) bool { return f.Name == required }) {
				t.Errorf("strict policy sent %d probes or missed the required failure", posts.Load())
			}
		} else if posts.Load() != 1 || !slices.ContainsFunc(report.Factors, func(f attestation.FactorResult) bool {
			return f.Name == attestation.FactorE2EEUsable && f.Status == attestation.Fail
		}) {
			t.Errorf("default policy sent %d probes or missed the HTTP failure", posts.Load())
		}
	}
}
