package verify

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/attestpipeline"
	"github.com/13rac1/teep/internal/config"
)

// teep verify checks the gateway quote that the instances share once.
func TestMergeReplicasGatewayOnce(t *testing.T) {
	calls := make(map[string]int)
	opts := withProvider(t, &Options{ProviderName: "nearcloud", ModelName: "m", Offline: true, Config: &config.Config{},
		Provider: &config.Provider{Name: "nearcloud", E2EE: true}})
	p := &attestpipeline.Verifier{
		Config:  opts.Config,
		Offline: true,
		TDX: func(_ context.Context, quote string) *attestation.TDXVerifyResult {
			calls[quote]++
			return &attestation.TDXVerifyResult{}
		},
		AttestClient:   &http.Client{},
		ComposeSources: attestation.NewComposeSources(nil, true),
	}
	instance := func(quote, id string) *attestation.RawAttestation {
		return &attestation.RawAttestation{IntelQuote: quote, ModelInstanceID: id,
			GatewayIntelQuote: "gateway-quote", GatewayNonceHex: "n", GatewayAppCompose: "c"}
	}
	raw := instance("quote-a", "19ae")
	raw.Replicas = []*attestation.RawAttestation{instance("quote-b", "a8a2"), instance("quote-c", "cc79"), instance("quote-d", "19ae")}

	if _, err := p.Verify(t.Context(), &attestpipeline.InstanceRequest{
		Provider: opts.prov,
		Model:    opts.ModelName,
		Raw:      raw,
	}); err != nil {
		t.Fatal(err)
	}
	for quote, want := range map[string]int{"gateway-quote": 1, "quote-a": 1, "quote-b": 1, "quote-c": 1, "quote-d": 1} {
		if calls[quote] != want {
			t.Errorf("%s verified %d times, want %d", quote, calls[quote], want)
		}
	}
}

// teep verify checks every instance of a NEAR cloud model: a quote that
// fails on one replica fails the factor in the report and names the replica.
func TestMergeReplicasReplicaFailure(t *testing.T) {
	opts := withProvider(t, &Options{ProviderName: "nearcloud", ModelName: "m", Offline: true, Config: &config.Config{},
		Provider: &config.Provider{Name: "nearcloud", E2EE: true}})
	p := &attestpipeline.Verifier{
		Config:  opts.Config,
		Offline: true,
		TDX: func(_ context.Context, quote string) *attestation.TDXVerifyResult {
			if quote == "replica-quote" {
				return &attestation.TDXVerifyResult{ParseErr: errors.New("quote does not parse")}
			}
			return &attestation.TDXVerifyResult{}
		},
		AttestClient:   &http.Client{},
		ComposeSources: attestation.NewComposeSources(nil, true),
	}

	raw := &attestation.RawAttestation{IntelQuote: "first-quote", ModelInstanceID: "19ae"}
	aloneRes, err := p.Verify(t.Context(), &attestpipeline.InstanceRequest{Provider: opts.prov, Model: opts.ModelName, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	alone := aloneRes.Report
	// The last report must still fail even though the preceding report
	// from the same VM passed the quote check.
	raw.Replicas = []*attestation.RawAttestation{
		{IntelQuote: "second-quote", ModelInstanceID: "cc79"},
		{IntelQuote: "replica-quote", ModelInstanceID: "cc79"},
	}
	mergedRes, err := p.Verify(t.Context(), &attestpipeline.InstanceRequest{Provider: opts.prov, Model: opts.ModelName, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	merged := mergedRes.Report
	if got := merged.Metadata["instances"]; got != "3 reports (19ae, cc79, cc79)" {
		t.Errorf("instances = %q", got)
	}
	var replicaFailures int
	for i, f := range merged.Factors {
		if f.Status == attestation.Fail && strings.HasPrefix(f.Detail, "instance cc79: ") {
			replicaFailures++
			if alone.Factors[i].Status == attestation.Fail {
				t.Errorf("factor %s failed without the replica", f.Name)
			}
		}
	}
	if replicaFailures == 0 {
		t.Fatalf("no factor names the failing replica: %+v", merged.Factors)
	}
}
