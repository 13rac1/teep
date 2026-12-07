// Package verify implements attestation verification orchestration, extracted
// from cmd/teep for testability. Run is the primary entry point.
package verify

import (
	"errors"
	"fmt"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/nearroute"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct"
)

// providerEnvVars maps provider names to their API key environment variables.
// Unexported to prevent accidental mutation by importers; use ProviderEnvVar
// to look up individual entries. This satisfies the repo's "no exported
// mutable package-level vars (maps/slices/pointers)" guidance.
var providerEnvVars = map[string]string{
	"venice":            "VENICE_API_KEY",
	"neardirect":        "NEARAI_API_KEY",
	"nearcloud":         "NEARAI_API_KEY",
	"nanogpt":           "NANOGPT_API_KEY",
	"phalacloud":        "PHALA_API_KEY",
	"chutes":            "CHUTES_API_KEY",
	"tinfoil_v3_cloud":  "TINFOIL_API_KEY",
	"tinfoil_v3_direct": "TINFOIL_API_KEY",
	"trustedrouter":     "TRUSTEDROUTER_API_KEY",
}

// ProviderEnvVar returns the API key environment variable name for the given
// provider, and whether the provider is known. Safe for concurrent use;
// callers cannot mutate the underlying map.
func ProviderEnvVar(name string) (string, bool) {
	v, ok := providerEnvVars[name]
	return v, ok
}

// HasProviderEnvVar reports whether the given provider (or any provider with
// the given prefix) has an entry in the env var map. Used by the teeplint
// checker to verify all providers have env var entries.
func HasProviderEnvVar(prov string) bool {
	if _, ok := providerEnvVars[prov]; ok {
		return true
	}
	for k := range providerEnvVars {
		if strings.HasPrefix(k, prov) {
			return true
		}
	}
	return false
}

func newAttester(name string, cp *config.Provider, offline bool) (provider.Attester, error) {
	if name == "tinfoil_v3_direct" {
		return nil, errors.New(tinfoil.DirectDisabledMessage)
	}
	switch name {
	case "venice":
		return venice.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "neardirect":
		if _, err := nearroute.ParseOrigin(cp.BaseURL); err != nil {
			return nil, err
		}
		return neardirect.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "nearcloud":
		return nearcloud.NewAttester(cp.APIKey, offline), nil
	case "nanogpt":
		return nanogpt.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "phalacloud":
		return phalacloud.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "chutes":
		return chutes.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "tinfoil_v3_cloud":
		return tinfoil.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	case "tinfoil_v3_direct":
		resolver := tinfoil.NewDirectResolver(cp.APIKey, offline)
		return tinfoil.NewDirectAttester(resolver, cp.APIKey, offline), nil
	case "trustedrouter":
		if _, err := tlsct.HTTPSOriginAuthority(cp.BaseURL); err != nil {
			return nil, fmt.Errorf("trustedrouter base_url: %w", err)
		}
		return trustedrouter.NewAttester(cp.BaseURL, cp.APIKey, offline), nil
	default:
		return nil, fmt.Errorf("unknown provider %q (supported: venice, neardirect, nearcloud, nanogpt, phalacloud, chutes, tinfoil_v3_cloud, tinfoil_v3_direct (disabled), trustedrouter)", name)
	}
}

func newReportDataVerifier(name string) provider.ReportDataVerifier {
	switch name {
	case "venice":
		return venice.ReportDataVerifier{}
	case "neardirect", "nearcloud":
		return neardirect.ReportDataVerifier{}
	case "nanogpt":
		// NanoGPT relays dstack and Chutes evidence; each format has its own
		// REPORTDATA binding. SYNC: proxy.fromConfig for nanogpt.
		return multi.Verifier{
			Verifiers: map[attestation.BackendFormat]provider.ReportDataVerifier{
				attestation.FormatDstack: venice.ReportDataVerifier{},
				attestation.FormatChutes: chutes.ReportDataVerifier{},
			},
		}
	case "phalacloud":
		return multi.Verifier{
			Verifiers: map[attestation.BackendFormat]provider.ReportDataVerifier{
				attestation.FormatDstack: venice.ReportDataVerifier{},
			},
		}
	case "chutes":
		return chutes.ReportDataVerifier{}
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		return tinfoil.ReportDataVerifier{}
	case "trustedrouter":
		return trustedrouter.NewReportDataVerifier()
	default:
		return nil
	}
}

// newGatewayReportDataVerifier returns the REPORTDATA verifier for a
// provider's gateway quote (GatewayIntelQuote), or nil for providers
// without a TDX gateway — evalGatewayReportDataBinding then fails closed if
// gateway evidence is present.
// SYNC: proxy.fromConfig sets Provider.GatewayReportDataVerifier for the
// same providers.
func newGatewayReportDataVerifier(name string) provider.ReportDataVerifier {
	switch name {
	case "nearcloud":
		return nearcloud.GatewayReportDataVerifier{}
	case "venice", "nanogpt":
		// The gateway quote of the compatibility route binds the same
		// keccak256(signing key)+nonce REPORTDATA as the dstack model quote,
		// so the verifier is shared.
		return venice.ReportDataVerifier{}
	case "phalacloud":
		// The report of /v1/aci/attestation binds the keyset digest and the
		// client nonce through the ACI/1 §3.2 statement.
		return aci.StatementReportDataVerifier{}
	default:
		return nil
	}
}

// supplyChainPolicy returns the supply chain policy for a known provider
// name, or an error for an unrecognized one. Known providers always return
// non-nil: a real policy or the NoSupplyChainPolicy sentinel (SEE:
// attestation.NoSupplyChainSurface).
func supplyChainPolicy(name string) (*attestation.SupplyChainPolicy, error) {
	switch name {
	case "venice":
		return venice.SupplyChainPolicy(), nil
	case "neardirect":
		return neardirect.SupplyChainPolicy(), nil
	case "nearcloud":
		return nearcloud.SupplyChainPolicy(), nil
	case "nanogpt":
		return nanogpt.SupplyChainPolicy(), nil
	case "phalacloud":
		return phalacloud.SupplyChainPolicy(), nil
	case "chutes":
		return attestation.NoSupplyChainPolicy(), nil // cosign+IMA model, no docker-compose surface
	case "tinfoil_v3_cloud":
		return tinfoil.CloudSupplyChainPolicy(), nil
	case "tinfoil_v3_direct":
		return tinfoil.DirectSupplyChainPolicy(), nil
	case "trustedrouter":
		return trustedrouter.SupplyChainPolicy(), nil
	default:
		return nil, fmt.Errorf("unknown provider %q: no supply chain policy mapping", name)
	}
}

// unprobedModels returns the provider's table of models that serve an
// endpoint the chat probe of teep verify does not cover, or nil for a
// provider without one. The table maps a model id to its endpoint kind.
func unprobedModels(name string) func(model string) (string, bool) {
	switch name {
	case "neardirect", "nearcloud":
		return nearroute.UnprobedKind
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		return tinfoil.UnprobedKind
	case "phalacloud":
		return phalacloud.UnprobedKind
	default:
		return nil
	}
}

func inapplicableFactors(providerName string) attestation.InapplicableFactors {
	switch providerName {
	case "venice", "neardirect", "nearcloud", "nanogpt", "phalacloud":
		return attestation.DefaultInapplicableFactors()
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		return tinfoil.InapplicableFactors()
	case "chutes":
		return chutes.InapplicableFactors()
	case "trustedrouter":
		return trustedrouter.InapplicableFactors()
	default:
		return attestation.DefaultInapplicableFactors()
	}
}

// providerUsesTLSBinding returns true for providers that perform live TLS
// channel binding (comparing the live peer SPKI against an attested
// fingerprint). Tinfoil uses FetchAttestationWithTLS and verifies the live
// peer SPKI; other providers use E2EE signing-key binding or pinned TLS.
func providerUsesTLSBinding(providerName string) bool {
	switch providerName {
	case "tinfoil_v3_cloud", "tinfoil_v3_direct", "nearcloud", "neardirect", "phalacloud", "trustedrouter":
		return true
	default:
		return false
	}
}

// e2eeEnabledByDefault reports whether the named provider has E2EE enabled
// by default in config.go's applyAPIKeyEnv.
func e2eeEnabledByDefault(name string) bool {
	switch name {
	case "venice", "nearcloud", "neardirect", "chutes", "tinfoil_v3_cloud", "tinfoil_v3_direct", "phalacloud", "nanogpt":
		return true
	default:
		return false
	}
}

// chatPathForProvider returns the upstream chat completions path for the named provider.
func chatPathForProvider(name string) string {
	switch name {
	case "venice":
		return "/api/v1/chat/completions"
	case "nearcloud", "neardirect", "nanogpt", "phalacloud", "trustedrouter":
		return "/v1/chat/completions"
	case "chutes":
		return "/v1/chat/completions"
	case "tinfoil_v3_cloud", "tinfoil_v3_direct":
		return "/v1/chat/completions"
	default:
		return ""
	}
}
