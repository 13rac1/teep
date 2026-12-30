package verify

import (
	"testing"

	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
)

func TestNearReplayConfigurationIndependentOfProbe(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		cp := &config.Provider{BaseURL: "https://API.NEAR.AI:443", E2EE: enabled}
		recorded, err := nearCaptureConfig(nearTestProvider(t, "nearcloud", cp), cp)
		if err != nil {
			t.Fatal(err)
		}
		for _, probe := range []string{"skipped", "success", "failure"} {
			manifest := &capture.Manifest{Provider: "nearcloud", NearConfig: recorded}
			if probe != "skipped" {
				if enabled {
					manifest.E2EE = &capture.E2EEOutcome{Attempted: true, Failed: probe == "failure"}
				} else {
					manifest.TLSInference = &capture.TLSInferenceOutcome{Attempted: true, Failed: probe == "failure"}
				}
			}
			if _, err := validateNearReplay(manifest, nearTestProvider(t, manifest.Provider, cp), cp, nil); err != nil {
				t.Fatal(err)
			}
			changed := *cp
			changed.E2EE = !enabled
			if _, err := validateNearReplay(manifest, nearTestProvider(t, manifest.Provider, &changed), &changed, nil); err == nil {
				t.Fatal("accepted changed inference mode")
			}
			changed = *cp
			changed.BaseURL = "https://completions.near.ai"
			if _, err := validateNearReplay(manifest, nearTestProvider(t, manifest.Provider, &changed), &changed, nil); err != nil {
				t.Fatal("unused NearCloud base_url changed replay:", err)
			}
			manifest.NearConfig = nil
			if _, err := validateNearReplay(manifest, nearTestProvider(t, manifest.Provider, cp), cp, nil); err == nil {
				t.Fatal("inferred missing configuration from probe")
			}
		}
	}
}

func TestNearRecordedSelectionValidation(t *testing.T) {
	index := uint64(1)
	cp := &config.Provider{BaseURL: "https://completions.near.ai", E2EE: true}
	cfg, err := nearCaptureConfig(nearTestProvider(t, "neardirect", cp), cp)
	if err != nil {
		t.Fatal(err)
	}
	makeManifest := func() *capture.Manifest {
		return &capture.Manifest{Provider: "neardirect", Model: "model", NearConfig: cfg, NearRoute: &capture.NearRoute{Canonical: "model.completions.near.ai", Index: &index, Authority: "model-i1.completions.near.ai", Mode: "discovered"}}
	}
	entries := []capture.RecordedEntry{
		{Method: "GET", URL: "https://completions.near.ai/endpoints", Status: 200, Body: []byte(`{"endpoints":[{"domain":"model.completions.near.ai","models":["model"]}]}`)},
		{Method: "GET", URL: "https://completions.near.ai/backends/count?domain=model.completions.near.ai", Status: 200, Body: []byte(`{"domain":"model.completions.near.ai","requested_domain":"model.completions.near.ai","healthy":2,"total":2}`)},
		// This is routing validation only. The production verifier must authenticate peer evidence afterwards.
		{Method: "GET", URL: "https://model-i1.completions.near.ai/v1/attestation/report", Status: 200, TLSVersion: "TLS 1.3", PeerSPKIDER: []byte("not trusted by this validation")},
	}
	if _, err := validateNearReplay(makeManifest(), nearTestProvider(t, "neardirect", cp), cp, entries); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*capture.Manifest){
		func(m *capture.Manifest) { m.NearRoute.Mode = "explicit" },
		func(m *capture.Manifest) { m.NearRoute.Index = nil },
		func(m *capture.Manifest) { value := uint64(2); m.NearRoute.Index = &value },
		func(m *capture.Manifest) { m.NearRoute.Authority = "other-i1.completions.near.ai" },
		func(m *capture.Manifest) { m.NearRoute.Canonical = "other.completions.near.ai" },
	} {
		manifest := makeManifest()
		change(manifest)
		if _, err := validateNearReplay(manifest, nearTestProvider(t, manifest.Provider, cp), cp, entries); err == nil {
			t.Fatal("accepted tampered route")
		}
	}
	for i := range entries {
		incomplete := append([]capture.RecordedEntry{}, entries[:i]...)
		incomplete = append(incomplete, entries[i+1:]...)
		if _, err := validateNearReplay(makeManifest(), nearTestProvider(t, "neardirect", cp), cp, incomplete); err == nil {
			t.Fatalf("accepted missing entry %d", i)
		}
	}
	for _, badQuery := range []string{
		"domain=model.completions.near.ai&%ZZ",
		"domain=model.completions.near.ai;extra=1",
		"domain=model.completions.near.ai&domain=model.completions.near.ai",
	} {
		tampered := append([]capture.RecordedEntry{}, entries...)
		tampered[1].URL = "https://completions.near.ai/backends/count?" + badQuery
		if _, err := validateNearReplay(makeManifest(), nearTestProvider(t, "neardirect", cp), cp, tampered); err == nil {
			t.Fatalf("accepted malformed count query %q", badQuery)
		}
	}
}

// nearTestProvider constructs the named NEAR provider from cp, as Run does.
func nearTestProvider(t *testing.T, name string, cp *config.Provider) *provider.Provider {
	t.Helper()
	return withProvider(t, &Options{ProviderName: name, Provider: cp}).prov
}
