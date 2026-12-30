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
	key               provider.AuthorizationKeyKind
	keyFormats        map[attestation.BackendFormat]provider.AuthorizationKeyKind
	usesTLSBinding    bool
	keyOnly           bool
	stickyE2EEFailure bool
	retryAfter        bool
	singleChatOnly    bool
	retry             bool
	routesByKey       bool
	aciSessions       bool
	validates         bool
	reportRoute       provider.ReportRouteKind
	sevFromProv       bool
	keyBinding        provider.E2EEKeyBindingKind
	router            bool
	inapplicable      attestation.InapplicableFactors
}

// wantCapabilities is what construction sets for each provider. The
// tinfoil_v3_direct case is unreachable while the provider is disabled.
var wantCapabilities = map[string]capabilities{
	"venice": {
		key: provider.AuthorizationKeyByFormat,
		keyFormats: map[attestation.BackendFormat]provider.AuthorizationKeyKind{
			attestation.FormatDstack: provider.AuthorizationKeySecp256k1,
			attestation.FormatACI1:   provider.AuthorizationKeySecp256k1,
			attestation.FormatNear:   provider.AuthorizationKeyNearModel,
		},
		keyOnly:        true,
		retryAfter:     true,
		singleChatOnly: true,
		reportRoute:    provider.ReportRouteStatic,
		validates:      true,
		keyBinding:     provider.E2EEKeyBoundByACIGateway,
		inapplicable:   attestation.DefaultInapplicableFactors(),
	},
	"nanogpt": {
		key: provider.AuthorizationKeyByFormat,
		keyFormats: map[attestation.BackendFormat]provider.AuthorizationKeyKind{
			attestation.FormatACI1: provider.AuthorizationKeyACIv2,
		},
		stickyE2EEFailure: true,
		reportRoute:       provider.ReportRouteStatic,
		keyBinding:        provider.E2EEKeyBoundByACIGateway,
		inapplicable:      attestation.DefaultInapplicableFactors(),
	},
	"chutes":           {key: provider.AuthorizationKeyMLKEM768, reportRoute: provider.ReportRouteStatic, inapplicable: chutesProvider.InapplicableFactors()},
	"neardirect":       {usesTLSBinding: true, retry: true, key: provider.AuthorizationKeyNearModel, singleChatOnly: true, validates: true, reportRoute: provider.ReportRouteEstablished, inapplicable: attestation.DefaultInapplicableFactors()},
	"nearcloud":        {usesTLSBinding: true, retry: true, key: provider.AuthorizationKeyNearModel, singleChatOnly: true, routesByKey: true, validates: true, reportRoute: provider.ReportRouteStatic, inapplicable: attestation.DefaultInapplicableFactors()},
	"phalacloud":       {usesTLSBinding: true, retry: true, key: provider.AuthorizationKeyACIv2, aciSessions: true, keyBinding: provider.E2EEKeyBoundByACIGateway, inapplicable: attestation.DefaultInapplicableFactors()},
	"tinfoil_v3_cloud": {usesTLSBinding: true, retry: true, key: provider.AuthorizationKeyEHBP, sevFromProv: true, keyBinding: provider.E2EEKeyBoundByGateway, router: true, inapplicable: tinfoil.InapplicableFactors()},
}

// testKeyPolicy is the key policy that construction sets for the named
// provider (SEE: TestConstructionSetsCapabilities).
func testKeyPolicy(name string) keyPolicy {
	if name == "tinfoil_v3_direct" {
		// Disabled; its construction case sets the capabilities of tinfoil_v3_cloud.
		name = "tinfoil_v3_cloud"
	}
	c := wantCapabilities[name]
	return keyPolicy{kind: c.key, formats: c.keyFormats, routesByModelKey: c.routesByKey, usesTLSBinding: c.usesTLSBinding, keyOnly: c.keyOnly, aciSessions: c.aciSessions, stickyE2EEFailure: c.stickyE2EEFailure}
}

// testCapabilityProvider is a provider with the name and the capability
// fields that construction sets for it. The disabled tinfoil_v3_direct has
// the fields of tinfoil_v3_cloud, without router evidence and with the key
// bound by the model endpoint.
func testCapabilityProvider(name string) *provider.Provider {
	c := wantCapabilities[name]
	if name == "tinfoil_v3_direct" {
		c = wantCapabilities["tinfoil_v3_cloud"]
		c.router, c.keyBinding = false, provider.E2EEKeyBoundByModel
	}
	p := &provider.Provider{
		Name: name, AuthorizationKey: c.key, AuthorizationKeyFormats: c.keyFormats,
		UsesTLSBinding: c.usesTLSBinding, KeyOnlyAuthorization: c.keyOnly,
		StickyE2EEFailure: c.stickyE2EEFailure, HonorAttestationRetryAfter: c.retryAfter,
		SingleChatRequestOnly: c.singleChatOnly, AllowAuthorizedRetry: c.retry,
		RoutesByModelKey: c.routesByKey, ACISessions: c.aciSessions, ReportRoute: c.reportRoute,
		SEVCertsFromProvider: c.sevFromProv, E2EEKeyBinding: c.keyBinding,
		RouterEvidence: c.router, Inapplicable: c.inapplicable,
	}
	switch {
	case c.aciSessions:
		p.ClassifyRejection = provider.ACISessionRejection
	case c.key == provider.AuthorizationKeyEHBP:
		p.ClassifyRejection = provider.EHBPRejection
	case c.key == provider.AuthorizationKeyNearModel && c.routesByKey:
		p.ClassifyRejection = provider.NearCloudRejection
	case c.key == provider.AuthorizationKeyNearModel:
		p.ClassifyRejection = provider.NearDirectRejection
	case c.keyOnly:
		p.ClassifyRejection = provider.NearV4RelayRejection
	default:
		p.ClassifyRejection = provider.NoKeyRejection
	}
	return p
}

// setTestCapabilities gives prov the name and the capability fields of the
// named provider (SEE: testCapabilityProvider) and keeps its other fields.
func setTestCapabilities(prov *provider.Provider, name string) {
	c := testCapabilityProvider(name)
	prov.AllowAuthorizedRetry = c.AllowAuthorizedRetry
	prov.Name, prov.AuthorizationKey, prov.AuthorizationKeyFormats = c.Name, c.AuthorizationKey, c.AuthorizationKeyFormats
	prov.UsesTLSBinding, prov.KeyOnlyAuthorization, prov.StickyE2EEFailure = c.UsesTLSBinding, c.KeyOnlyAuthorization, c.StickyE2EEFailure
	prov.HonorAttestationRetryAfter, prov.SingleChatRequestOnly, prov.ReportRoute = c.HonorAttestationRetryAfter, c.SingleChatRequestOnly, c.ReportRoute
	prov.ClassifyRejection = c.ClassifyRejection
	prov.RoutesByModelKey, prov.ACISessions = c.RoutesByModelKey, c.ACISessions
	prov.SEVCertsFromProvider, prov.E2EEKeyBinding, prov.RouterEvidence, prov.Inapplicable = c.SEVCertsFromProvider, c.E2EEKeyBinding, c.RouterEvidence, c.Inapplicable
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
			got := capabilities{
				retry: p.AllowAuthorizedRetry, key: p.AuthorizationKey, usesTLSBinding: p.UsesTLSBinding,
				keyOnly: p.KeyOnlyAuthorization, stickyE2EEFailure: p.StickyE2EEFailure,
				retryAfter: p.HonorAttestationRetryAfter, singleChatOnly: p.SingleChatRequestOnly,
				routesByKey: p.RoutesByModelKey, aciSessions: p.ACISessions,
				validates: p.ValidateModel != nil, reportRoute: p.ReportRoute, sevFromProv: p.SEVCertsFromProvider,
				keyBinding: p.E2EEKeyBinding, router: p.RouterEvidence,
			}
			if got.retry != want.retry || got.key != want.key || got.usesTLSBinding != want.usesTLSBinding ||
				got.keyOnly != want.keyOnly || got.stickyE2EEFailure != want.stickyE2EEFailure ||
				got.retryAfter != want.retryAfter || got.singleChatOnly != want.singleChatOnly ||
				got.routesByKey != want.routesByKey || got.aciSessions != want.aciSessions ||
				got.validates != want.validates || got.reportRoute != want.reportRoute || got.sevFromProv != want.sevFromProv ||
				got.keyBinding != want.keyBinding || got.router != want.router || p.ClassifyRejection == nil {
				t.Errorf("capabilities = %+v, want %+v", got, want)
			}
			if len(p.AuthorizationKeyFormats) != len(want.keyFormats) {
				t.Errorf("AuthorizationKeyFormats = %v, want %v", p.AuthorizationKeyFormats, want.keyFormats)
			}
			for format, kind := range want.keyFormats {
				if p.AuthorizationKeyFormats[format] != kind {
					t.Errorf("AuthorizationKeyFormats[%s] = %v, want %v", format, p.AuthorizationKeyFormats[format], kind)
				}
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
	if p.AllowAuthorizedRetry || p.ACISessions || p.RoutesByModelKey || p.SEVCertsFromProvider || p.ValidateModel != nil ||
		p.KeyOnlyAuthorization || p.StickyE2EEFailure || p.HonorAttestationRetryAfter || p.SingleChatRequestOnly || p.ClassifyRejection != nil ||
		p.ReportRoute != provider.ReportRouteResolve {
		t.Error("a zero provider has a capability")
	}
	if _, err := validateAuthorizationKey(provider.AuthorizationKeySecp256k1, "not-a-key"); err == nil {
		t.Error("secp256k1 accepted invalid key")
	}
	if _, err := validateAuthorizationKey(provider.AuthorizationKeyMLKEM768, "not-a-key"); err == nil {
		t.Error("ML-KEM-768 accepted invalid key")
	}
}
