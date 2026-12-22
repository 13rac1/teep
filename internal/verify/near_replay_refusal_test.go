package verify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/venice"
)

func TestNearReplayRefusesInconsistentManifest(t *testing.T) {
	index := uint64(1)
	direct := &config.Provider{BaseURL: "https://completions.near.ai", E2EE: true}
	directConfig, err := nearCaptureConfig(nearTestProvider(t, "neardirect", direct), direct)
	if err != nil {
		t.Fatal(err)
	}
	cloud := &config.Provider{E2EE: true}
	cloudTLS := &config.Provider{}
	cloudTLSConfig, err := nearCaptureConfig(nearTestProvider(t, "nearcloud", cloudTLS), cloudTLS)
	if err != nil {
		t.Fatal(err)
	}
	cloudConfig, err := nearCaptureConfig(nearTestProvider(t, "nearcloud", cloud), cloud)
	if err != nil {
		t.Fatal(err)
	}
	endpoints := capture.RecordedEntry{Method: "GET", URL: "https://completions.near.ai/endpoints", Status: 200, Body: []byte(`{}`)}
	count := capture.RecordedEntry{Method: "GET", URL: "https://completions.near.ai/backends/count?domain=model.completions.near.ai", Status: 200, Body: []byte(`{}`)}
	discovered := func() *capture.Manifest {
		return &capture.Manifest{Provider: "neardirect", Model: "model", NearConfig: directConfig,
			NearRoute: &capture.NearRoute{Canonical: "model.completions.near.ai", Index: &index, Authority: "model-i1.completions.near.ai", Mode: "discovered"}}
	}
	withMode := func(mode string, index *uint64) *capture.Manifest {
		m := discovered()
		m.NearRoute.Mode, m.NearRoute.Index = mode, index
		return m
	}

	for _, tc := range []struct {
		name     string
		manifest *capture.Manifest
		cp       *config.Provider
		entries  []capture.RecordedEntry
		want     string
	}{
		{"probe outcome contradicts E2EE mode", &capture.Manifest{Provider: "nearcloud", NearConfig: cloudConfig, TLSInference: &capture.TLSInferenceOutcome{Attempted: true}}, cloud, nil,
			"probe outcome contradicts configured inference mode"},
		{"probe outcome contradicts TLS mode", &capture.Manifest{Provider: "nearcloud", NearConfig: cloudTLSConfig, E2EE: &capture.E2EEOutcome{Attempted: true}}, cloudTLS, nil,
			"probe outcome contradicts configured inference mode"},
		{"cloud capture has a direct route", &capture.Manifest{Provider: "nearcloud", NearConfig: cloudConfig, NearRoute: &capture.NearRoute{Authority: "a.completions.near.ai"}}, cloud, nil,
			"NearCloud capture contains a direct route"},
		{"direct capture has no route", &capture.Manifest{Provider: "neardirect", NearConfig: directConfig}, direct, nil,
			"no recorded direct route"},
		{"static route has an index", withMode("static", &index), direct, nil,
			"static capture route contains an index"},
		{"indexed route has no index", withMode("discovered", nil), direct, nil,
			"indexed capture route has no index"},
		{"static route has discovery metadata", withMode("static", nil), direct, []capture.RecordedEntry{endpoints},
			"static captured route contains discovery metadata"},
		{"repeated endpoint metadata", discovered(), direct, []capture.RecordedEntry{endpoints, endpoints},
			"invalid or repeated captured endpoint metadata"},
		{"failed endpoint metadata", discovered(), direct, []capture.RecordedEntry{{Method: "GET", URL: "https://completions.near.ai/endpoints", Status: 500}},
			"invalid or repeated captured endpoint metadata"},
		{"endpoint metadata with query", discovered(), direct, []capture.RecordedEntry{{Method: "GET", URL: "https://completions.near.ai/endpoints?x=1", Status: 200}},
			"invalid or repeated captured endpoint metadata"},
		{"count for another domain", discovered(), direct, []capture.RecordedEntry{{Method: "GET", URL: "https://completions.near.ai/backends/count?domain=other.completions.near.ai", Status: 200}},
			"invalid or repeated captured count metadata"},
		{"repeated count metadata", discovered(), direct, []capture.RecordedEntry{count, count},
			"invalid or repeated captured count metadata"},
		{"count with extra query", discovered(), direct, []capture.RecordedEntry{{Method: "GET", URL: "https://completions.near.ai/backends/count?domain=model.completions.near.ai&x=1", Status: 200}},
			"invalid or repeated captured count metadata"},
		{"unparsable entry URL", discovered(), direct, []capture.RecordedEntry{{Method: "GET", URL: "https://[::1/endpoints"}},
			"missing ']' in host"},
		{"explicit route has count metadata", withMode("explicit", &index), direct, []capture.RecordedEntry{count},
			"explicit indexed capture contains count metadata"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route, err := validateNearReplay(tc.manifest, nearTestProvider(t, tc.manifest.Provider, tc.cp), tc.cp, tc.entries)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
			if route.Authority() != "" {
				t.Fatalf("route %q returned with an error", route.Authority())
			}
		})
	}
}

func TestValidateNearEvidenceRoute(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://model-i1.completions.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	evidence := func(change func(*capture.RecordedEntry)) capture.RecordedEntry {
		entry := capture.RecordedEntry{Method: http.MethodGet, URL: "https://model-i1.completions.near.ai/v1/attestation/report?nonce=1",
			Status: http.StatusOK, TLSVersion: "TLS 1.3", PeerSPKIDER: []byte{1}}
		change(&entry)
		return entry
	}
	same := evidence(func(*capture.RecordedEntry) {})
	other := capture.RecordedEntry{Method: http.MethodGet, URL: "https://completions.near.ai/endpoints", Status: http.StatusOK}
	if err := validateNearEvidenceRoute([]capture.RecordedEntry{other, same}, route); err != nil {
		t.Fatalf("matching evidence refused: %v", err)
	}

	const mismatch = "does not match selected route"
	for _, tc := range []struct {
		name    string
		entries []capture.RecordedEntry
		want    string
	}{
		{"no evidence", []capture.RecordedEntry{other}, "no attestation for selected NEAR route"},
		{"unparsable URL", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.URL = "https://[::1/v1/attestation/report" })}, "missing ']' in host"},
		{"other host", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.URL = "https://model-i2.completions.near.ai/v1/attestation/report" })}, mismatch},
		{"no TLS", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.URL = "http://model-i1.completions.near.ai/v1/attestation/report" })}, mismatch},
		{"other method", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.Method = http.MethodPost })}, mismatch},
		{"failed answer", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.Status = http.StatusBadGateway })}, mismatch},
		{"TLS 1.2", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.TLSVersion = "TLS 1.2" })}, mismatch},
		{"no peer key", []capture.RecordedEntry{evidence(func(e *capture.RecordedEntry) { e.PeerSPKIDER = nil })}, mismatch},
		{"repeated evidence", []capture.RecordedEntry{same, same}, mismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateNearEvidenceRoute(tc.entries, route); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestRecordNearSelection(t *testing.T) {
	direct := &config.Provider{BaseURL: "https://completions.near.ai", APIKey: "key"}
	t.Run("other providers record nothing", func(t *testing.T) {
		opts := &Options{prov: nearTestProvider(t, "nearcloud", &config.Provider{E2EE: true})}
		if err := recordNearSelection(opts, venice.NewAttester("https://venice.test", "key", true)); err != nil || opts.nearRoute != nil {
			t.Fatalf("recorded %v, %v; want nothing", opts.nearRoute, err)
		}
	})
	t.Run("attester without a selection", func(t *testing.T) {
		opts := &Options{prov: nearTestProvider(t, "neardirect", direct), ModelName: "model"}
		err := recordNearSelection(opts, venice.NewAttester("https://venice.test", "key", true))
		if err == nil || !strings.Contains(err.Error(), "does not expose completed selection") || opts.nearRoute != nil {
			t.Fatalf("error = %v, route = %v", err, opts.nearRoute)
		}
	})
	t.Run("selection not completed", func(t *testing.T) {
		opts := &Options{prov: nearTestProvider(t, "neardirect", direct), ModelName: "model"}
		err := recordNearSelection(opts, neardirect.NewAttester("https://completions.near.ai", "key", true))
		if err == nil || !strings.Contains(err.Error(), "route selection was not completed") || opts.nearRoute != nil {
			t.Fatalf("error = %v, route = %v", err, opts.nearRoute)
		}
	})
	t.Run("static route has no index", func(t *testing.T) {
		opts := &Options{prov: nearTestProvider(t, "neardirect", direct), ModelName: "model"}
		if err := recordNearSelection(opts, neardirect.NewAttester("https://203.0.113.5:8443", "key", true)); err != nil {
			t.Fatal(err)
		}
		route := opts.nearRoute
		if route == nil || route.Mode != "static" || route.Index != nil || route.Authority != "203.0.113.5:8443" {
			t.Fatalf("recorded route = %+v, want a static route without index", route)
		}
	})
}
