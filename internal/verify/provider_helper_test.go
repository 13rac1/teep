package verify

import (
	"context"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
)

// withProvider names the provider in opts.Provider and constructs opts.prov
// as Run does, for a test that calls a step of Run directly.
func withProvider(t *testing.T, opts *Options) *Options {
	t.Helper()
	if opts.Provider == nil {
		opts.Provider = &config.Provider{BaseURL: "https://127.0.0.1:1"}
	}
	if opts.Config == nil {
		opts.Config = &config.Config{}
	}
	cp := *opts.Provider
	cp.Name = opts.ProviderName
	if cp.BaseURL == "" {
		cp.BaseURL = "https://127.0.0.1:1"
	}
	if cp.Name == "venice" {
		cp.Routes = admissionRoutes()
	}
	opts.Provider = &cp
	p, err := opts.newProvider()
	if err != nil {
		t.Fatal(err)
	}
	opts.prov = p
	return opts
}

// testProvider constructs the named provider with base URL baseURL.
func testProvider(t *testing.T, name, baseURL string) *provider.Provider {
	t.Helper()
	return withProvider(t, &Options{ProviderName: name, Provider: &config.Provider{BaseURL: baseURL, APIKey: "key"}}).prov
}

// testReportDataVerifier is the REPORTDATA verifier that construction sets
// for the named provider.
func testReportDataVerifier(t *testing.T, name string) provider.ReportDataVerifier {
	t.Helper()
	return testProvider(t, name, "https://127.0.0.1:1").ReportDataVerifier
}

// probeUnpinned runs a single unpinned standalone probe through the production
// testStandaloneInference path for unit tests.
func probeUnpinned(ctx context.Context, opts *Options, route provider.ResolvedRoute, raw *attestation.RawAttestation) *attestation.E2EETestResult {
	client := e2eeTestClient(ctx)
	defer client.CloseIdleConnections()
	var key e2ee.NearModelKey
	if opts.prov.UsesNearV4(opts.ModelName) {
		var err error
		key, err = e2ee.ParseNearModelKey(raw.SigningKey)
		if err != nil {
			return &attestation.E2EETestResult{Attempted: true, Err: err}
		}
	}
	probe, _, err := testStandaloneInference(ctx, opts, route, raw, key, nil, client)
	if err != nil {
		return &attestation.E2EETestResult{Attempted: true, Err: err}
	}
	return probe.e2ee
}

// Options without a configuration fails with an error before registry.New,
// as Options without a provider does, instead of a nil dereference in the
// measurement policy merge.
func TestNewProviderRefusesNilConfig(t *testing.T) {
	opts := &Options{ProviderName: "venice", Provider: &config.Provider{Name: "venice"}}
	if _, err := opts.newProvider(); err == nil || !strings.Contains(err.Error(), "no configuration") {
		t.Fatalf("err = %v, want an error that names the missing configuration", err)
	}
}
