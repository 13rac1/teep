package proxy

import (
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	chutesProvider "github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/tinfoil"

	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/registry"
)

// capabilities holds the provider fields that select behavior in place of the
// provider name.
type capabilities struct {
	key          provider.AuthorizationKeyKind
	routesByKey  bool
	aciSessions  bool
	validates    bool
	reportRoute  provider.ReportRouteKind
	sevFromProv  bool
	inapplicable attestation.InapplicableFactors
}

// wantCapabilities is what construction sets for each provider. The
// tinfoil_v3_direct case is unreachable while the provider is disabled.
var wantCapabilities = map[string]capabilities{
	"venice":           {inapplicable: attestation.DefaultInapplicableFactors()},
	"nanogpt":          {inapplicable: attestation.DefaultInapplicableFactors()},
	"chutes":           {inapplicable: chutesProvider.InapplicableFactors()},
	"neardirect":       {key: provider.AuthorizationKeyNearModel, validates: true, reportRoute: provider.ReportRouteEstablished, inapplicable: attestation.DefaultInapplicableFactors()},
	"nearcloud":        {key: provider.AuthorizationKeyNearModel, routesByKey: true, validates: true, reportRoute: provider.ReportRouteStatic, inapplicable: attestation.DefaultInapplicableFactors()},
	"phalacloud":       {key: provider.AuthorizationKeyACIv2, aciSessions: true, inapplicable: attestation.DefaultInapplicableFactors()},
	"tinfoil_v3_cloud": {key: provider.AuthorizationKeyEHBP, sevFromProv: true, inapplicable: tinfoil.InapplicableFactors()},
}

// testKeyPolicy is the key policy that construction sets for the named
// provider (SEE: TestConstructionSetsCapabilities).
func testKeyPolicy(name string) keyPolicy {
	if name == "tinfoil_v3_direct" {
		// Disabled; its construction case sets the capabilities of tinfoil_v3_cloud.
		name = "tinfoil_v3_cloud"
	}
	c := wantCapabilities[name]
	return keyPolicy{kind: c.key, routesByModelKey: c.routesByKey}
}

// Construction sets the capability fields of every provider; a provider
// without a capability keeps the zero value.
func TestConstructionSetsCapabilities(t *testing.T) {
	baseURLs := map[string]string{
		"venice": "https://api.venice.ai", "nanogpt": "https://nano-gpt.com/api", "chutes": "https://api.chutes.ai",
		"neardirect": "https://completions.near.ai", "nearcloud": "https://cloud-api.near.ai",
		"phalacloud": "https://tee.redpill.ai", "tinfoil_v3_cloud": "https://inference.tinfoil.sh",
	}
	for name, want := range wantCapabilities {
		t.Run(name, func(t *testing.T) {
			cp := &config.Provider{Name: name, BaseURL: baseURLs[name], APIKey: "test-key", E2EE: true}
			p, err := registry.New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
			if err != nil {
				t.Fatal(err)
			}
			got := capabilities{key: p.AuthorizationKey, routesByKey: p.RoutesByModelKey, aciSessions: p.ACISessions,
				validates: p.ValidateModel != nil, reportRoute: p.ReportRoute, sevFromProv: p.SEVCertsFromProvider}
			if got.key != want.key || got.routesByKey != want.routesByKey || got.aciSessions != want.aciSessions ||
				got.validates != want.validates || got.reportRoute != want.reportRoute || got.sevFromProv != want.sevFromProv {
				t.Errorf("capabilities = %+v, want %+v", got, want)
			}
			if len(p.Inapplicable) != len(want.inapplicable) {
				t.Fatalf("inapplicable factors = %d, want %d", len(p.Inapplicable), len(want.inapplicable))
			}
			for factor, reason := range want.inapplicable {
				if p.Inapplicable[factor] != reason {
					t.Errorf("inapplicable %s = %q, want %q", factor, p.Inapplicable[factor], reason)
				}
			}
		})
	}
}

// The zero value of each field is the safe one: no key is accepted, and no
// behavior of attested sessions or a provider's collateral proxy is assumed.
// Inapplicable has no safe zero value; construction sets it for every
// provider.
func TestCapabilityZeroValues(t *testing.T) {
	if _, err := validateAuthorizationKey(provider.AuthorizationKeyNone, "04"); err == nil {
		t.Error("a provider without a key kind accepted a key")
	}
	var p provider.Provider
	if p.ACISessions || p.RoutesByModelKey || p.SEVCertsFromProvider || p.ValidateModel != nil ||
		p.ReportRoute != provider.ReportRouteResolve {
		t.Error("a zero provider has a capability")
	}
}
