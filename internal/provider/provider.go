// Package provider defines the Provider struct and the Attester and
// RequestPreparer interfaces used by all TEE-capable AI backends.
//
// Dependency flow: attestation → e2ee → provider → proxy → cmd
// Provider uses attestation types but is not imported by attestation.
package provider

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
)

// Attester fetches raw attestation data from a TEE provider.
// Implementations are in the provider-specific sub-packages.
type Attester interface {
	FetchAttestation(ctx context.Context, model string, nonce attestation.Nonce) (*attestation.RawAttestation, error)
}

// E2EEMaterial holds the minimum information needed to encrypt a single
// Chutes E2EE request without full re-attestation: instance ID, ML-KEM
// public key, single-use nonce, and resolved chute UUID.
type E2EEMaterial struct {
	InstanceID string
	E2EPubKey  string // base64-encoded ML-KEM-768 public key
	E2ENonce   string // single-use nonce from /e2e/instances
	ChuteID    string // resolved chute UUID
}

// E2EEMaterialFetcher provides lightweight E2EE key material from a nonce
// pool without full re-attestation. Used by Chutes to avoid the expensive
// /chutes/{id}/evidence + TDX verification roundtrip on every request.
// MarkFailed records that an instance produced an error so the pool can
// prefer other instances. Invalidate discards all cached material for a
// chute, forcing a fresh fetch on the next request.
type E2EEMaterialFetcher interface {
	FetchE2EEMaterial(ctx context.Context, model string) (*E2EEMaterial, error)
	MarkFailed(chuteID, instanceID string)
	Invalidate(chuteID string)
}

// PreparationData is immutable authenticated material acquired with this request's authorization.
// It must not be populated from inbound headers or inference bodies.
type PreparationData struct {
	Model    string
	ModelKey e2ee.NearModelKey
	NearV4   *e2ee.NearV4
}

// RequestPreparer injects provider-specific headers into an outgoing upstream
// request. e2eeHeaders contains pre-built E2EE protocol headers (may be nil
// when E2EE is disabled or for Chutes paths). meta is non-nil for Chutes requests.
// path is the endpoint path for this request (e.g. "/v1/embeddings"); used by
// Chutes to set X-E2E-Path dynamically per endpoint type.
type RequestPreparer interface {
	PrepareRequest(req *http.Request, e2eeHeaders http.Header, meta *e2ee.ChutesE2EE, stream bool, path string, authenticated PreparationData) error
}

// RequestEncryptor encrypts an outgoing request body for a provider's E2EE
// protocol. The endpoint identifies the canonical route kind (chat,
// embeddings, images, etc.) used to select field-encryption policy.
//
// Exactly one of EncryptResult.Session, .Chutes, .EHBP, or .NearV4 is non-nil:
//   - Venice/NearCloud/ACI: Session (field-level Decryptor)
//   - Chutes: Chutes (full-body relay state)
//   - Tinfoil/EHBP: EHBP (full-body state, decrypted before relay)
//   - NEAR v4: NearV4 (sealed chat frame session)
type RequestEncryptor interface {
	EncryptRequest(body []byte, raw *attestation.RawAttestation, endpoint e2ee.EndpointType) (e2ee.EncryptResult, error)
	// CoversE2EE reports whether the provider's E2EE covers endpoint. With
	// E2EE enabled, teep refuses an endpoint that it does not cover.
	CoversE2EE(endpoint e2ee.EndpointType) bool
}

// InferenceEncryptor is an optional interface for RequestEncryptor
// implementations that consume the validated InferenceInput directly (such as
// validated NEAR model keys, route-scoped protocol selection, or relay model
// rewriting).
type InferenceEncryptor interface {
	EncryptInference(input *InferenceInput) (e2ee.EncryptResult, error)
}

// ModelLister fetches the list of available models from a provider.
// Each entry is a json.RawMessage conforming to the OpenAI model object schema.
// Implementations may cache results internally.
type ModelLister interface {
	ListModels(ctx context.Context) ([]json.RawMessage, error)
}

// ReportDataVerifier validates that TDX REPORTDATA binds the expected identity.
// Each provider implements its own binding scheme (e.g. Venice uses
// keccak256-derived address, NEAR uses sha256(signing_address + tls_fingerprint)).
type ReportDataVerifier interface {
	VerifyReportData(reportData [64]byte, raw *attestation.RawAttestation, nonce attestation.Nonce) (detail string, err error)
}

// E2EEKeyBindingKind states which attestation binds the key that clients
// encrypt to.
type E2EEKeyBindingKind int

const (
	// E2EEKeyBoundByModel states that the model endpoint's attestation
	// binds the key, and E2EE authorization requires the core REPORTDATA
	// factor.
	E2EEKeyBoundByModel E2EEKeyBindingKind = iota
	// E2EEKeyBoundByACIGateway states that in an ACI/1 response the
	// gateway's attestation binds the key (ACI/1 defines signing_public_key as the
	// gateway's endorsed E2EE key, SEE: aci.Parse); in another format the
	// model endpoint's does.
	E2EEKeyBoundByACIGateway
	// E2EEKeyBoundByGateway states that the gateway's attestation binds the
	// key in every format (the Tinfoil router: its REPORTDATA binds the HPKE key,
	// SEE: tinfoil.asGatewayEvidence).
	E2EEKeyBoundByGateway
)

// ReportRouteKind selects the route of a report request without authority.
type ReportRouteKind int

const (
	// ReportRouteResolve resolves the route as a request does.
	ReportRouteResolve ReportRouteKind = iota
	// ReportRouteEstablished uses the route that the attester established
	// for the model, and fails without one.
	ReportRouteEstablished
	// ReportRouteStatic uses StaticRoute.
	ReportRouteStatic
)

// RejectionClassifier inspects a documented pre-inference rejection envelope
// and restores the bounded response body for normal error handling.
type RejectionClassifier func(resp *http.Response, path, chatPath string, nearV4 bool) (bool, error)

// AuthorizationKeyKind is the kind of E2EE key of an authorization.
type AuthorizationKeyKind int

const (
	// AuthorizationKeyNone accepts no key.
	AuthorizationKeyNone AuthorizationKeyKind = iota
	// AuthorizationKeyNearModel is a NEAR Ed25519 model key.
	AuthorizationKeyNearModel
	// AuthorizationKeyEHBP is an X25519 HPKE key of EHBP.
	AuthorizationKeyEHBP
	// AuthorizationKeyACIv2 is a secp256k1 key of E2EE v2.
	AuthorizationKeyACIv2
	// AuthorizationKeySecp256k1 is an uncompressed secp256k1 model or gateway key.
	AuthorizationKeySecp256k1
	// AuthorizationKeyMLKEM768 is a Chutes ML-KEM-768 model key.
	AuthorizationKeyMLKEM768
	// AuthorizationKeyByFormat selects the cryptographic key kind by
	// attestation.BackendFormat via Provider.AuthorizationKeyFormats.
	AuthorizationKeyByFormat
)

// E2EETestKind selects the encrypted request that teep verify sends to test
// a provider's E2EE.
type E2EETestKind int

const (
	// E2EETestNone sends no E2EE test request from the evidence path. The
	// shared authorization path tests E2EE with its inference request.
	E2EETestNone E2EETestKind = iota
	// E2EETestChutes sends a Chutes E2EE request.
	E2EETestChutes
	// E2EETestACIv2 sends an E2EE v2 request to the ACI/1 gateway key.
	E2EETestACIv2
)

// NoUnprobedModels is the UnprobedModels value of a provider whose models
// all serve chat completions, the endpoint of the teep verify probe.
func NoUnprobedModels(string) (string, bool) { return "", false }

// Provider is a fully constructed TEE-capable AI backend. It combines the data from
// config.Provider with the behavioral interfaces Attester and Preparer.
//
// The zero value is not useful; construct with registry.New or fill fields directly.
type Provider struct {
	NearV4Selected func(string) bool
	// NearV4RelayModel maps an exact relay ID to its configured sealed model.
	NearV4RelayModel func(string) string
	// Name is the canonical provider identifier (e.g. "venice", "neardirect").
	Name string

	// BaseURL is the upstream API root (e.g. "https://api.venice.ai").
	BaseURL string

	// BasePathPrefix is an optional validated path prefix from BaseURL (such as
	// "/api" for NanoGPT) prepended to endpoint paths when StaticRoute carries
	// only the canonical HTTPS origin.
	BasePathPrefix string

	// APIKey is the resolved API key. Never log this directly; use
	// config.RedactKey.
	APIKey string

	// ChatPath is the API path for chat completions (e.g. "/api/v1/chat/completions").
	ChatPath string

	// EmbeddingsPath is the upstream API path for embeddings (e.g. "/v1/embeddings").
	// Empty means the provider does not support embeddings via this proxy.
	EmbeddingsPath string

	// AudioPath is the upstream API path for audio transcriptions
	// (e.g. "/v1/audio/transcriptions"). Empty means unsupported.
	AudioPath string

	// ImagesPath is the upstream API path for image generations
	// (e.g. "/v1/images/generations"). Empty means unsupported.
	ImagesPath string

	// RerankPath is the upstream API path for reranking
	// (e.g. "/v1/rerank"). Empty means unsupported.
	RerankPath string

	// ScorePath is the upstream API path for score requests
	// (e.g. "/v1/score"). Empty means unsupported.
	ScorePath string

	// CompletionsPath is the upstream API path for text completions
	// (e.g. "/v1/completions"). Empty means unsupported.
	CompletionsPath string
	// PrivacyClassifyPath and PrivacyRedactPath are the upstream API paths
	// of privacy classification and redaction (e.g. "/v1/privacy/classify").
	// Empty means unsupported.
	PrivacyClassifyPath string
	PrivacyRedactPath   string

	// ImagesEditsPath is the upstream API path for image edits
	// (e.g. "/v1/images/edits", multipart). Empty means unsupported.
	ImagesEditsPath string

	// ResponsesPath is the upstream API path for responses
	// (e.g. "/v1/responses"). Empty means unsupported.
	ResponsesPath string

	// SpeechPath is the upstream API path for text-to-speech
	// (e.g. "/v1/audio/speech"). Empty means unsupported.
	SpeechPath string

	// E2EE indicates whether this provider supports end-to-end encryption.
	E2EE bool

	// Encryptor encrypts outgoing chat request bodies for the provider's
	// E2EE protocol. Non-nil when E2EE is true.
	Encryptor RequestEncryptor

	// SkipSigningKeyCache indicates the provider needs fresh attestation for
	// each E2EE request (e.g. Chutes requires per-request instance/nonce data).
	SkipSigningKeyCache bool

	// E2EEMaterialFetcher provides lightweight E2EE material from a nonce
	// pool for providers that separate attestation from E2EE key exchange
	// (Chutes). When set, the proxy uses this instead of full re-attestation
	// for cache-hit E2EE requests.
	E2EEMaterialFetcher E2EEMaterialFetcher

	// Attester fetches raw attestation from the provider's attestation endpoint.
	// May be nil if the provider does not support attestation.
	Attester Attester

	// StaticRoute is the validated origin for a static provider.
	StaticRoute ResolvedRoute

	// ReportRoute selects the route of a report request that names no
	// authority. The zero value resolves the route as a request does.
	ReportRoute ReportRouteKind

	// AuthorizationKey is the kind of E2EE key that an authorization checks.
	// The zero value accepts no key.
	AuthorizationKey AuthorizationKeyKind
	// AuthorizationKeyFormats maps attestation.BackendFormat to its
	// cryptographic key kind when AuthorizationKey is AuthorizationKeyByFormat.
	AuthorizationKeyFormats map[attestation.BackendFormat]AuthorizationKeyKind
	// KeyOnlyAuthorization authorizes key-bound E2EE routes without TLS SPKI
	// pinning.
	KeyOnlyAuthorization bool
	// StickyE2EEFailure records a persistent per-scope E2EE failure state on
	// post-relay decryption failures until a fresh re-verification publishes.
	StickyE2EEFailure bool
	// HonorAttestationRetryAfter honors one bounded HTTP 429 Retry-After delay
	// on attestation fetch errors.
	HonorAttestationRetryAfter bool
	// SingleChatRequestOnly restricts encrypted chat requests to n=1 before
	// model rewriting.
	SingleChatRequestOnly bool
	// ClassifyRejection inspects a documented pre-inference rejection envelope
	// for this provider and restores the bounded response body. Every
	// constructed provider assigns a classifier (or NoKeyRejection).
	ClassifyRejection RejectionClassifier

	// AllowAuthorizedRetry permits one retry in the shared inference loop
	// for the proxy and standalone verification. It does not control invalidation.
	AllowAuthorizedRetry bool

	// RoutesByModelKey states that the gateway routes a request by the
	// attested model key, also with E2EE off: the authorization checks the
	// key, and HTTP 421 on chat completions is a stale-key rejection.
	RoutesByModelKey bool

	// ACISessions states that the provider serves each request through
	// attested ACI/1 sessions with signed receipts: teep audits the sessions,
	// checks the receipt of every HTTP 200 response, refuses another 2xx
	// status, and reads a stream to its end after the client leaves.
	ACISessions bool

	// ValidateModel checks a model name before routing. Nil means no check
	// beyond the provider's model resolution.
	ValidateModel func(string) error

	// SEVCertsFromProvider states that the SEV-SNP certificates come from the
	// provider's proxy of AMD KDS in place of AMD KDS. The verification
	// policy is the same.
	SEVCertsFromProvider bool

	// Inapplicable lists the factors that do not apply to the provider's
	// evidence, with the reason. Construction sets it for every provider
	// (teeplint checks this); attestation.BuildReport replaces nil with
	// DefaultInapplicableFactors and logs a warning.
	Inapplicable attestation.InapplicableFactors

	// E2EEKeyBinding states which attestation binds the E2EE key
	// (SEE: GatewayBindsE2EEKey). Construction sets it for every provider
	// (teeplint checks this).
	E2EEKeyBinding E2EEKeyBindingKind

	// RouterEvidence states that the provider's evidence attests one router
	// that serves every model: one authorization covers all models of an
	// authority (SEE: AuthorizationKey.EvidenceScope). Construction sets it
	// for every provider (teeplint checks this).
	RouterEvidence bool

	// E2EETest selects the E2EE test request of teep verify. Construction
	// sets it for every provider (teeplint checks this).
	E2EETest E2EETestKind

	// UnprobedModels returns the endpoint kind of a model that serves an
	// endpoint the teep verify chat probe does not cover, and false for
	// another model. Construction sets it for every provider (teeplint
	// checks this), to NoUnprobedModels for a provider without such models.
	UnprobedModels func(model string) (kind string, ok bool)

	// ResolveRoute selects one immutable route before authorization access.
	ResolveRoute func(context.Context, string) (ResolvedRoute, error)

	// Preparer injects provider-specific headers into outgoing requests.
	// May be nil if no special headers are needed.
	Preparer RequestPreparer

	// ReportDataVerifier validates REPORTDATA binding for this provider.
	// May be nil if the provider does not support REPORTDATA verification.
	ReportDataVerifier ReportDataVerifier

	// GatewayReportDataVerifier validates REPORTDATA binding for this
	// provider's gateway quote (GatewayIntelQuote). Nil for providers
	// without a TDX gateway; evalGatewayReportDataBinding fails closed when
	// gateway evidence is present and no verifier ran.
	GatewayReportDataVerifier ReportDataVerifier

	// UsesTLSBinding requires atomic authorization and a transport authenticated
	// against the attested SPKI before request transmission. Pools are scoped
	// to the provider, authority, and attested key. The derived live-peer
	// identity must be present in the verification report.
	UsesTLSBinding bool

	// RequiresGatewayAttestation states that every attestation response from
	// this provider must carry a verified gateway TDX or SEV-SNP quote.
	// BuildReport fails closed via evidence_verified if both gateway results
	// are absent.
	RequiresGatewayAttestation bool

	// SupplyChainPolicy defines the allowed container image repos for this
	// provider. Never nil on a constructed Provider: set a real policy, or
	// attestation.NoSupplyChainPolicy() for a provider with no supply chain
	// surface. SEE: registry.New, which calls Validate and rejects nil.
	SupplyChainPolicy *attestation.SupplyChainPolicy

	// MeasurementPolicy is the merged TDX measurement allowlist for this
	// provider's model backend CVM (Go defaults + global TOML + per-provider TOML).
	MeasurementPolicy attestation.MeasurementPolicy

	// GatewayMeasurementPolicy is the merged TDX measurement allowlist for
	// this provider's gateway CVM. Zero value for non-gateway providers.
	GatewayMeasurementPolicy attestation.MeasurementPolicy

	// ModelLister fetches available models from the provider's discovery API.
	// May be nil if the provider does not support model listing.
	ModelLister ModelLister
}

// GatewayBindsE2EEKey reports whether the gateway attestation, not the model
// endpoint's, binds the key clients encrypt to in a response of format.
// E2EE authorization then requires gateway_tee_reportdata_binding instead of
// the core factor (SEE: attestation.ReportInput.E2EEKeyBoundByGateway).
func (p *Provider) GatewayBindsE2EEKey(format attestation.BackendFormat) bool {
	switch p.E2EEKeyBinding {
	case E2EEKeyBoundByGateway:
		return true
	case E2EEKeyBoundByACIGateway:
		return format == attestation.FormatACI1
	default:
		return false
	}
}

// UsesAuthorization selects the shared store for proxy requests and the
// corresponding admission checks for standalone probes. A probe can encrypt
// even when the operator has disabled proxy encryption.
func (p *Provider) UsesAuthorization(encrypted bool) bool {
	return p.UsesTLSBinding || (encrypted && p.KeyOnlyAuthorization)
}

// UsesNearV4 selects sealed chat before authorization for an exact model.
func (p *Provider) UsesNearV4(model string) bool {
	return p.NearV4Selected != nil && p.NearV4Selected(model) || p.NearV4RelayModel != nil && p.NearV4RelayModel(model) != ""
}

// UsesStrictChatSchema reports whether the provider's active E2EE encryptor
// validates chat requests against a closed field schema that rejects proxy
// extension fields such as chat_template_kwargs.
func (p *Provider) UsesStrictChatSchema() bool {
	if p == nil || !p.E2EE || p.Encryptor == nil {
		return false
	}
	s, ok := p.Encryptor.(interface{ StrictChatSchema() bool })
	return ok && s.StrictChatSchema()
}
