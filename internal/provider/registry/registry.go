// Package registry constructs each supported provider from its configuration.
package registry

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	chutesProvider "github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/nearroute"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct"
)

// Disabled returns the error that refuses a disabled provider, and nil for
// another name.
func Disabled(name string) error {
	if name == "tinfoil_v3_direct" {
		return errors.New(tinfoil.DirectDisabledMessage)
	}
	return nil
}

// New constructs a provider.Provider from a config.Provider. It is the one
// place in code that selects provider behavior by provider name: teep serve
// and teep verify read the fields it sets. Configuration defaults are also
// keyed by provider name: the default allow_fail lists in internal/config
// and the measurement defaults in internal/defaults.
func New(
	cp *config.Provider,
	offline bool,
	policy attestation.MeasurementPolicy,
	gatewayPolicy attestation.MeasurementPolicy,
) (*provider.Provider, error) {
	if err := Disabled(cp.Name); err != nil {
		return nil, err
	}
	p := &provider.Provider{
		Name:                     cp.Name,
		BaseURL:                  cp.BaseURL,
		APIKey:                   cp.APIKey,
		E2EE:                     cp.E2EE,
		MeasurementPolicy:        policy,
		GatewayMeasurementPolicy: gatewayPolicy,
	}
	switch cp.Name {
	case "venice":
		p.Inapplicable = attestation.DefaultInapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByACIGateway
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestVenice
		p.AuthorizationKey = provider.AuthorizationKeyNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UsesTLSBinding = false
		p.SkipSigningKeyCache = false
		p.SEVCertsFromProvider = false
		p.UnprobedModels = provider.NoUnprobedModels
		p.ChatPath = "/api/v1/chat/completions"
		p.Attester = venice.NewAttester(cp.BaseURL, cp.APIKey, offline)
		p.Preparer = venice.NewPreparer(cp.APIKey)
		p.Encryptor = venice.NewE2EE()
		p.ReportDataVerifier = venice.ReportDataVerifier{}
		// The ACI/1 gateway quote binds the same keccak256(signing key)+nonce
		// REPORTDATA as the dstack model quote, so the verifier is shared.
		p.GatewayReportDataVerifier = venice.ReportDataVerifier{}
		p.SupplyChainPolicy = venice.SupplyChainPolicy()
		p.ModelLister = venice.NewModelLister(cp.BaseURL, cp.APIKey, config.NewAttestationClient(offline))
	case "neardirect":
		p.Inapplicable = attestation.DefaultInapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByModel
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.UnprobedModels = nearroute.UnprobedKind
		p.AuthorizationKey = provider.AuthorizationKeyNearModel
		p.ValidateModel = nearroute.ValidateModel
		p.ReportRoute = provider.ReportRouteEstablished
		if _, err := nearroute.ParseOrigin(cp.BaseURL); err != nil {
			return nil, err
		}
		p.ChatPath = "/v1/chat/completions"
		p.EmbeddingsPath = "/v1/embeddings"
		p.AudioPath = "/v1/audio/transcriptions"
		p.ImagesPath = "/v1/images/generations"
		p.RerankPath = "/v1/rerank"
		p.ScorePath = "/v1/score"
		// NEAR model hosts encrypt completions; NEAR's gateway does not, so
		// nearcloud has no completions route.
		p.CompletionsPath = "/v1/completions"
		p.PrivacyClassifyPath = "/v1/privacy/classify"
		p.PrivacyRedactPath = "/v1/privacy/redact"
		p.ImagesEditsPath = "/v1/images/edits"
		p.ResponsesPath = "/v1/responses"
		rdVerifier := neardirect.ReportDataVerifier{}
		attester := neardirect.NewAttester(cp.BaseURL, cp.APIKey, offline)
		p.Attester = attester
		p.ResolveRoute = attester.ResolveRoute
		p.UsesTLSBinding = true
		p.SkipSigningKeyCache = false
		p.SEVCertsFromProvider = false
		p.Encryptor = neardirect.NewE2EE()
		p.Preparer = neardirect.NewPreparer(cp.APIKey)
		p.ReportDataVerifier = rdVerifier
		p.SupplyChainPolicy = neardirect.SupplyChainPolicy()
		p.ModelLister = provider.NewOwnedByModelLister(
			"https://"+nearcloud.GatewayHost(), cp.APIKey,
			config.NewAttestationClient(offline), "nearai",
		)
	case "nearcloud":
		p.Inapplicable = attestation.DefaultInapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByModel
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestNone
		p.ACISessions = false
		p.UnprobedModels = nearroute.UnprobedKind
		p.AuthorizationKey = provider.AuthorizationKeyNearModel
		p.RoutesByModelKey = true
		p.ValidateModel = nearroute.ValidateModel
		p.ReportRoute = provider.ReportRouteStatic
		p.ChatPath = "/v1/chat/completions"
		p.ImagesPath = "/v1/images/generations"
		p.EmbeddingsPath = "/v1/embeddings"
		p.RerankPath = "/v1/rerank"
		p.ScorePath = "/v1/score"
		p.AudioPath = "/v1/audio/transcriptions"
		p.PrivacyClassifyPath = "/v1/privacy/classify"
		p.PrivacyRedactPath = "/v1/privacy/redact"
		p.ImagesEditsPath = "/v1/images/edits"
		p.ResponsesPath = "/v1/responses"
		p.Encryptor = neardirect.NewE2EE()
		rdVerifier := neardirect.ReportDataVerifier{}
		p.Attester = nearcloud.NewAttester(cp.APIKey, offline)
		p.Preparer = nearcloud.NewPreparer(cp.APIKey)
		p.ReportDataVerifier = rdVerifier
		p.GatewayReportDataVerifier = nearcloud.GatewayReportDataVerifier{}
		p.SupplyChainPolicy = nearcloud.SupplyChainPolicy()
		p.UsesTLSBinding = true
		p.RequiresGatewayAttestation = true
		p.SkipSigningKeyCache = false
		p.SEVCertsFromProvider = false
		p.BaseURL = "https://" + nearcloud.GatewayHost()
		route, err := provider.NewResolvedRoute(p.BaseURL, "")
		if err != nil {
			return nil, err
		}
		p.StaticRoute = route
		p.ModelLister = provider.NewOwnedByModelLister(
			"https://"+nearcloud.GatewayHost(), cp.APIKey,
			config.NewAttestationClient(offline), "nearai",
		)
	case "nanogpt":
		p.Inapplicable = attestation.DefaultInapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByACIGateway
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestACIv2
		p.AuthorizationKey = provider.AuthorizationKeyNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UsesTLSBinding = false
		p.SkipSigningKeyCache = false
		p.SEVCertsFromProvider = false
		p.UnprobedModels = provider.NoUnprobedModels
		p.ChatPath = "/v1/chat/completions"
		p.Attester = nanogpt.NewAttester(cp.BaseURL, cp.APIKey, offline)
		p.ModelLister = nanogpt.NewModelLister(cp.BaseURL, cp.APIKey, config.NewAttestationClient(offline))
		p.Preparer = nanogpt.NewPreparer(cp.APIKey)
		// E2EE v2 to the ACI/1 gateway key; it refuses other formats.
		p.Encryptor = aci.NewE2EE()
		p.ReportDataVerifier = multi.Verifier{
			Verifiers: map[attestation.BackendFormat]provider.ReportDataVerifier{
				attestation.FormatDstack: venice.ReportDataVerifier{},
				attestation.FormatChutes: chutesProvider.ReportDataVerifier{},
			},
		}
		p.GatewayReportDataVerifier = venice.ReportDataVerifier{}
		p.SupplyChainPolicy = nanogpt.SupplyChainPolicy()
	case "phalacloud":
		p.Inapplicable = attestation.DefaultInapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByACIGateway
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestACIv2
		p.RoutesByModelKey = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UnprobedModels = phalacloud.UnprobedKind
		p.AuthorizationKey = provider.AuthorizationKeyACIv2
		p.ACISessions = true
		u, err := url.Parse(cp.BaseURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, fmt.Errorf("phalacloud base_url %q is invalid: must be an absolute URL", cp.BaseURL)
		}
		if path := strings.TrimSuffix(u.EscapedPath(), "/"); path != "" {
			base := *u
			base.Path = ""
			base.RawPath = ""
			base.RawQuery = ""
			base.Fragment = ""
			return nil, fmt.Errorf("phalacloud base_url %q must not include a path suffix; use %q", cp.BaseURL, base.String())
		}
		p.ChatPath = "/v1/chat/completions"
		p.EmbeddingsPath = "/v1/embeddings"
		p.Attester = phalacloud.NewAttester(cp.BaseURL, cp.APIKey, offline)
		p.Preparer = phalacloud.NewPreparer(cp.APIKey)
		// E2EE v2 to the ACI/1 gateway key; it refuses other formats.
		p.Encryptor = aci.NewE2EE()
		p.ModelLister = provider.NewValidatingModelLister(
			provider.NewModelLister(cp.BaseURL, cp.APIKey, config.NewAttestationClient(offline)),
			provider.ValidatePhalaEntry,
		)
		p.ReportDataVerifier = multi.Verifier{
			Verifiers: map[attestation.BackendFormat]provider.ReportDataVerifier{
				attestation.FormatDstack: venice.ReportDataVerifier{},
			},
		}
		// The report of /v1/aci/attestation binds the keyset digest and the
		// client nonce through the ACI/1 §3.2 statement.
		p.GatewayReportDataVerifier = aci.StatementReportDataVerifier{}
		p.SupplyChainPolicy = phalacloud.SupplyChainPolicy()
		// The keyset lists the TLS key of the base URL host, and the quote
		// binds the keyset: requests use the SPKI-pinned pool of that key.
		p.UsesTLSBinding = true
		p.SkipSigningKeyCache = false
		p.SEVCertsFromProvider = false
		p.BaseURL = u.Scheme + "://" + u.Host
		route, err := provider.NewResolvedRoute(p.BaseURL, "")
		if err != nil {
			return nil, err
		}
		p.StaticRoute = route
	case "chutes":
		p.Inapplicable = chutesProvider.InapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByModel
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestChutes
		p.AuthorizationKey = provider.AuthorizationKeyNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UsesTLSBinding = false
		p.SEVCertsFromProvider = false
		p.UnprobedModels = provider.NoUnprobedModels
		p.BaseURL = chutesProvider.DefaultLLMBaseURL
		platformAuthority, err := tlsct.HTTPSOriginAuthority(strings.TrimSuffix(cp.BaseURL, "/"))
		if err != nil {
			return nil, fmt.Errorf("chutes platform base_url: %w", err)
		}
		platformBaseURL := "https://" + platformAuthority
		p.ChatPath = "/v1/chat/completions"
		p.EmbeddingsPath = "/v1/embeddings"
		p.SkipSigningKeyCache = true
		attester := chutesProvider.NewAttester(platformBaseURL, cp.APIKey, offline)
		p.Attester = attester
		p.Encryptor = chutesProvider.NewE2EE()
		p.Preparer = chutesProvider.NewPreparer(cp.APIKey, platformBaseURL)
		p.ReportDataVerifier = chutesProvider.ReportDataVerifier{}
		// Chutes runs sek8s with cosign image admission + IMA; it has no
		// compose/component supply chain surface.
		p.SupplyChainPolicy = attestation.NoSupplyChainPolicy()
		p.ModelLister = chutesProvider.NewModelLister(chutesProvider.DefaultModelsBaseURL, cp.APIKey, config.NewAttestationClient(offline))
		p.E2EEMaterialFetcher = chutesProvider.NewNoncePool(
			platformBaseURL, cp.APIKey, attester.Resolver(), config.NewAttestationClient(offline),
		)
	case "tinfoil_v3_cloud":
		p.Inapplicable = tinfoil.InapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByGateway
		p.RouterEvidence = true
		p.E2EETest = provider.E2EETestNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UnprobedModels = tinfoil.UnprobedKind
		p.AuthorizationKey = provider.AuthorizationKeyEHBP
		p.SEVCertsFromProvider = true
		p.ChatPath = "/v1/chat/completions"
		p.EmbeddingsPath = "/v1/embeddings"
		p.AudioPath = "/v1/audio/transcriptions"
		p.ResponsesPath = "/v1/responses"
		p.SpeechPath = "/v1/audio/speech"
		p.UsesTLSBinding = true
		p.RequiresGatewayAttestation = true
		p.SkipSigningKeyCache = false
		p.Attester = tinfoil.NewAttester(cp.BaseURL, cp.APIKey, offline)
		p.Preparer = tinfoil.NewPreparer(cp.APIKey)
		p.Encryptor = tinfoil.NewE2EE()
		p.ReportDataVerifier = tinfoil.ReportDataVerifier{}
		// The Tinfoil-specific evaluators (attested Fulcio identity vs
		// policy) use this, not the generic compose dispatcher — a non-nil
		// TinfoilSC skips that path. SEE:
		// evalTinfoilProviderSignerRecognition.
		p.SupplyChainPolicy = tinfoil.CloudSupplyChainPolicy()
		route, err := provider.NewResolvedRoute(cp.BaseURL, tinfoil.RouterRepo)
		if err != nil {
			return nil, err
		}
		p.StaticRoute = route
		p.ModelLister = provider.NewValidatingModelLister(
			provider.NewModelLister(cp.BaseURL, cp.APIKey, config.NewAttestationClient(offline)),
			provider.ValidateTinfoilEntry,
		)

	case "tinfoil_v3_direct":
		p.Inapplicable = tinfoil.InapplicableFactors()
		p.E2EEKeyBinding = provider.E2EEKeyBoundByModel
		p.RouterEvidence = false
		p.E2EETest = provider.E2EETestNone
		p.RoutesByModelKey = false
		p.ACISessions = false
		p.ReportRoute = provider.ReportRouteResolve
		p.UnprobedModels = tinfoil.UnprobedKind
		p.AuthorizationKey = provider.AuthorizationKeyEHBP
		p.SEVCertsFromProvider = true
		resolver := tinfoil.NewDirectResolver(cp.APIKey, offline)
		p.BaseURL = tinfoil.DefaultBaseURL // fallback for model discovery
		p.ChatPath = "/v1/chat/completions"
		p.EmbeddingsPath = "/v1/embeddings"
		p.AudioPath = "/v1/audio/transcriptions"
		p.ResponsesPath = "/v1/responses"
		p.SpeechPath = "/v1/audio/speech"
		p.UsesTLSBinding = true
		p.SkipSigningKeyCache = false
		p.Attester = tinfoil.NewDirectAttester(resolver, cp.APIKey, offline)
		p.Preparer = tinfoil.NewPreparer(cp.APIKey)
		p.Encryptor = tinfoil.NewE2EE()
		p.ReportDataVerifier = tinfoil.ReportDataVerifier{}
		// The Tinfoil-specific evaluators (attested Fulcio identity vs
		// policy) use this, not the generic compose dispatcher. An unlisted
		// model repo signed by the Tinfoil org WARNs; a foreign signer
		// fails. SEE: attestation.OrgSignerPolicy.
		p.SupplyChainPolicy = tinfoil.DirectSupplyChainPolicy()
		p.ResolveRoute = resolver.ResolveRoute
		p.ModelLister = provider.NewValidatingModelLister(
			provider.NewModelLister(tinfoil.DefaultBaseURL, cp.APIKey, config.NewAttestationClient(offline)),
			provider.ValidateTinfoilEntry,
		)

	default:
		return nil, fmt.Errorf("unknown provider %q (supported: venice, neardirect, nearcloud, nanogpt, phalacloud, chutes, tinfoil_v3_cloud, tinfoil_v3_direct (disabled))", cp.Name)
	}

	if err := validate(p); err != nil {
		return nil, fmt.Errorf("provider %q: %w", cp.Name, err)
	}
	return p, nil
}

// validate refuses a constructed provider that leaves a verification step
// without its verifier. A missing verifier is a startup error, not a
// request-time skip.
func validate(p *provider.Provider) error {
	// The proxy and teep verify call the verifier only when it is set. With
	// a nil verifier, the tee_reportdata_binding factor fails with "no
	// REPORTDATA verifier configured": a provider that enforces the factor
	// is blocked, and a provider whose allow_fail list contains it (the
	// NanoGPT, Tinfoil Cloud and ACI/1 defaults) serves requests with the
	// binding of the quote unchecked.
	if p.ReportDataVerifier == nil {
		return errors.New("ReportDataVerifier is nil; each provider must verify the REPORTDATA binding")
	}
	// Every provider sets a real SupplyChainPolicy or the
	// NoSupplyChainPolicy sentinel, never nil; a malformed policy is a
	// startup error, not a request-time skip (SEE: NoSupplyChainSurface).
	return p.SupplyChainPolicy.Validate()
}
