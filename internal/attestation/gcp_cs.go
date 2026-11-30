package attestation

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/tlsct"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultGCPCSIssuer is the OIDC issuer for Google Cloud Confidential Space
	// attestation tokens.
	DefaultGCPCSIssuer = "https://confidentialcomputing.googleapis.com"

	// DefaultGCPCSOIDCDiscoveryURL is the OpenID Connect discovery document for
	// Google Cloud Confidential Space.
	DefaultGCPCSOIDCDiscoveryURL = "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration"

	// DefaultGCPCSJWKSURL is the default JWKS endpoint published by Google Cloud
	// Confidential Space OIDC discovery.
	DefaultGCPCSJWKSURL = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"

	// gcpCSJWTLeeway allows modest clock skew on nbf checks (matches RFC 7519
	// practice and TrustedRouter's Python verifier).
	gcpCSJWTLeeway = 60 * time.Second

	// maxGCPCSMetadataSize bounds OIDC discovery and JWKS response bodies.
	maxGCPCSMetadataSize = 256 << 10 // 256 KiB

	// maxGCPCSJWTSize bounds raw Confidential Space JWT inputs.
	maxGCPCSJWTSize = 1 << 20 // 1 MiB
)

// supportedGCPCSHWModels lists the Google Confidential Space hardware models
// accepted for attested production gateways.
var supportedGCPCSHWModels = map[string]bool{
	"GCP_INTEL_TDX":   true,
	"GCP_AMD_SEV":     true,
	"GCP_AMD_SEV_ES":  true,
	"GCP_AMD_SEV_SNP": true,
}

// GCPCSPolicy configures the expected identity claims for a Google Cloud
// Confidential Space gateway JWT.
type GCPCSPolicy struct {
	// Issuer defaults to DefaultGCPCSIssuer when empty.
	Issuer string
	// ExpectedAudience is the required aud claim (e.g. "quill-cloud").
	ExpectedAudience string
	// ExpectedImageDigests lists accepted container image digests
	// ("sha256:<64-hex>"). Empty disables digest matching (offline skip or
	// unconfigured policy).
	ExpectedImageDigests []string
	// ExpectedImageReferences optionally constrains submods.container.image_reference.
	ExpectedImageReferences []string
	// ExpectedImageRepoPrefix, when non-empty, requires image_reference to
	// begin with "<prefix>:" or "<prefix>@".
	ExpectedImageRepoPrefix string
	// PolicySource describes where ExpectedImageDigests came from for report
	// diagnostics (e.g. "configured policy" or "trust.trustedrouter.com/gcp-release.json").
	PolicySource string
	// ReleaseFetchErr records an online release manifest fetch failure so the
	// verifier can report gateway_tee_measurement as failed while still
	// evaluating the rest of the JWT.
	ReleaseFetchErr error
}

// GCPCSVerifyResult holds the structured outcome of Google Cloud Confidential
// Space OIDC EAT/JWT verification. Fields are populated even on partial failure
// so BuildReport can produce precise per-factor diagnostics.
type GCPCSVerifyResult struct {
	ParseErr                error
	CertChainErr            error
	SignatureErr            error
	ClaimsErr               error
	HWModelErr              error
	DebugEnabled            bool
	DebugDetail             string
	MeasurementChecked      bool
	MeasurementErr          error
	MeasurementDetail       string
	ReportDataBindingErr    error
	ReportDataBindingDetail string
	TCBStatus               string
	TCBDate                 string
	TCBEvalDataNum          int
	TCBErr                  error

	OnlineVerified   bool
	Offline          bool
	KeyID            string
	Issuer           string
	Audience         []string
	HWModel          string
	SWName           string
	SWVersion        []string
	DbgStat          string
	SecBoot          bool
	MemoryMonitoring bool
	ImageDigest      string
	ImageReference   string
	InstanceName     string
	Zone             string
	ProjectID        string
	ExpiresAt        time.Time
}

// GCPCSVerifier verifies Google Cloud Confidential Space RS256 OIDC JWTs with
// per-instance singleflight-coalesced JWKS caching. Zero global mutable state.
type GCPCSVerifier struct {
	oidcDiscoveryURL string
	jwksURL          string
	expectedIssuer   string

	mu       sync.RWMutex
	group    singleflight.Group
	cache    map[string]*jwksEntry
	cacheTTL time.Duration
	cooldown time.Duration
}

// DefaultGCPCSVerifier returns a verifier configured with Google Cloud
// Confidential Space's production OIDC discovery endpoint and issuer.
func DefaultGCPCSVerifier() *GCPCSVerifier {
	return NewGCPCSVerifier(DefaultGCPCSOIDCDiscoveryURL, "", DefaultGCPCSIssuer)
}

// NewGCPCSVerifier returns a verifier with explicit OIDC discovery URL,
// optional direct JWKS URL override, and expected issuer. Intended for tests
// and private mirrors.
func NewGCPCSVerifier(oidcDiscoveryURL, jwksURL, expectedIssuer string) *GCPCSVerifier {
	if expectedIssuer == "" {
		expectedIssuer = DefaultGCPCSIssuer
	}
	return &GCPCSVerifier{
		oidcDiscoveryURL: oidcDiscoveryURL,
		jwksURL:          jwksURL,
		expectedIssuer:   expectedIssuer,
		cache:            make(map[string]*jwksEntry),
		cacheTTL:         time.Hour,
		cooldown:         30 * time.Second,
	}
}

// Shutdown clears the cached JWKS entries. Safe to call multiple times.
func (v *GCPCSVerifier) Shutdown() {
	v.mu.Lock()
	defer v.mu.Unlock()
	clear(v.cache)
}

// Clone returns a new GCPCSVerifier with the same endpoints and issuer but an
// empty JWKS cache, so capture replay exercises recorded discovery and JWKS
// responses without sharing cache state.
func (v *GCPCSVerifier) Clone() *GCPCSVerifier {
	if v == nil {
		return nil
	}
	return NewGCPCSVerifier(v.oidcDiscoveryURL, v.jwksURL, v.expectedIssuer)
}

// gcpCSJWTHeader is the strictly decoded JWS header of a Confidential Space JWT.
type gcpCSJWTHeader struct {
	Alg  string    `json:"alg"`
	Kid  string    `json:"kid"`
	Typ  string    `json:"typ,omitempty"`
	Crit *[]string `json:"crit,omitempty"`
}

// gcpCSOIDCConfig is the OpenID Connect discovery document returned by
// https://confidentialcomputing.googleapis.com/.well-known/openid-configuration.
type gcpCSOIDCConfig struct {
	Issuer                           string   `json:"issuer"`
	JWKSURI                          string   `json:"jwks_uri"`
	SubjectTypesSupported            []string `json:"subject_types_supported,omitempty"`
	ResponseTypesSupported           []string `json:"response_types_supported,omitempty"`
	ClaimsSupported                  []string `json:"claims_supported,omitempty"`
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitempty"`
	ScopesSupported                  []string `json:"scopes_supported,omitempty"`
}

// gcpCSClaims captures the claims of a Google Confidential Space OIDC EAT/JWT.
type gcpCSClaims struct {
	jwt.RegisteredClaims
	EatNonce              jwt.ClaimStrings `json:"eat_nonce"`
	EatProfile            string           `json:"eat_profile,omitempty"`
	SecBoot               *bool            `json:"secboot"`
	OEMID                 int64            `json:"oemid,omitempty"`
	HWModel               string           `json:"hwmodel"`
	SWName                string           `json:"swname"`
	SWVersion             []string         `json:"swversion,omitempty"`
	AttesterTCB           []string         `json:"attester_tcb,omitempty"`
	DbgStat               string           `json:"dbgstat"`
	Submods               *gcpCSSubmods    `json:"submods"`
	TDX                   *gcpCSTDXClaims  `json:"tdx,omitempty"`
	TLSCertSHA256         string           `json:"tls_cert_sha256,omitempty"`
	WorkloadTLSCertSHA256 string           `json:"workload_tls_cert_sha256,omitempty"`
	GoogleServiceAccs     []string         `json:"google_service_accounts,omitempty"`
}

type gcpCSSubmods struct {
	ConfidentialSpace *gcpCSPlatformSubmod  `json:"confidential_space,omitempty"`
	Container         *gcpCSContainerSubmod `json:"container"`
	GCE               *gcpCSGCESubmod       `json:"gce,omitempty"`
}

type gcpCSPlatformSubmod struct {
	SupportAttributes []string               `json:"support_attributes,omitempty"`
	MonitoringEnabled *gcpCSMonitoringClaims `json:"monitoring_enabled,omitempty"`
}

type gcpCSMonitoringClaims struct {
	Memory *bool `json:"memory,omitempty"`
}

type gcpCSContainerSubmod struct {
	ImageReference string            `json:"image_reference"`
	ImageDigest    string            `json:"image_digest"`
	RestartPolicy  string            `json:"restart_policy,omitempty"`
	ImageID        string            `json:"image_id,omitempty"`
	EnvOverride    map[string]string `json:"env_override,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Args           []string          `json:"args,omitempty"`
	CmdOverride    []string          `json:"cmd_override,omitempty"`
}

type gcpCSGCESubmod struct {
	Zone          string `json:"zone,omitempty"`
	ProjectID     string `json:"project_id,omitempty"`
	ProjectNumber string `json:"project_number,omitempty"`
	InstanceName  string `json:"instance_name,omitempty"`
	InstanceID    string `json:"instance_id,omitempty"`
}

type gcpCSTDXClaims struct {
	GCPAttesterTCBStatus    string `json:"gcp_attester_tcb_status"`
	GCPAttesterTCBDate      string `json:"gcp_attester_tcb_date,omitempty"`
	TCBEvaluationDataNumber int    `json:"tcb_evaluation_data_number,omitempty"`
}

// Verify parses and verifies a Google Cloud Confidential Space JWT against
// Google's OIDC JWKS (when online), client challenge nonce, live TLS leaf
// certificate SHA-256, and container image policy.
func (v *GCPCSVerifier) Verify(
	ctx context.Context,
	rawJWT string,
	nonce Nonce,
	peerCertSHA256 string,
	policy *GCPCSPolicy,
	offline bool,
	client *http.Client,
	verificationTime time.Time,
) *GCPCSVerifyResult {
	if policy == nil {
		policy = &GCPCSPolicy{}
	}
	result := &GCPCSVerifyResult{Offline: offline}
	trimmed := strings.TrimSpace(rawJWT)
	if trimmed == "" {
		result.ParseErr = errors.New("empty Confidential Space JWT")
		return result
	}
	if len(trimmed) > maxGCPCSJWTSize {
		result.ParseErr = fmt.Errorf("JWT exceeds size limit (%d bytes)", maxGCPCSJWTSize)
		return result
	}

	header, err := parseGCPCSHeader(trimmed)
	if err != nil {
		result.ParseErr = err
		return result
	}
	result.KeyID = header.Kid

	now := verificationTime
	if now.IsZero() {
		now = time.Now()
	}

	claims, err := v.verifyTokenSignature(ctx, trimmed, offline, client, now, result)
	if err != nil {
		// If signature verification failed before claims could be populated,
		// decode claims structurally for diagnostics while keeping errors set.
		if claims == nil {
			claims, _ = parseGCPCSClaimsUnverified(trimmed)
		}
		if claims == nil {
			result.ParseErr = err
			return result
		}
	}

	populateGCPCSResultFields(claims, result)
	validateGCPCSClaims(claims, policy, v.expectedIssuer, now, result)
	checkGCPCSDebugAndHardware(claims, result)
	checkGCPCSMeasurement(claims, policy, offline, result)
	checkGCPCSBinding(claims, nonce, peerCertSHA256, result)
	checkGCPCSTCB(claims, result)
	return result
}

func parseGCPCSHeader(token string) (*gcpCSJWTHeader, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("expected 3 non-empty JWT segments, got %d", len(parts))
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var header gcpCSJWTHeader
	if _, _, err := jsonstrict.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("parse JWT header: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported JWT alg %q; expected RS256", header.Alg)
	}
	if header.Crit != nil {
		return nil, fmt.Errorf("unsupported JWT critical header parameter(s): %v", *header.Crit)
	}
	if header.Kid == "" {
		return nil, errors.New("JWT header missing non-empty kid")
	}
	return &header, nil
}

func parseGCPCSClaimsUnverified(token string) (*gcpCSClaims, error) {
	claims := &gcpCSClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		return nil, fmt.Errorf("parse JWT claims: %w", err)
	}
	return claims, nil
}

func (v *GCPCSVerifier) verifyTokenSignature(
	ctx context.Context,
	token string,
	offline bool,
	client *http.Client,
	now time.Time,
	result *GCPCSVerifyResult,
) (*gcpCSClaims, error) {
	if offline {
		claims, err := parseGCPCSClaimsUnverified(token)
		if err != nil {
			result.ParseErr = err
			return nil, err
		}
		return claims, nil
	}

	kf, err := v.getOrCreateKeyfunc(ctx, client)
	if err != nil {
		result.CertChainErr = err
		result.SignatureErr = fmt.Errorf("fetch Google Confidential Space JWKS: %w", err)
		return nil, err
	}

	parserOpts := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithoutClaimsValidation(), // claims are checked explicitly after signature verification
		jwt.WithTimeFunc(func() time.Time { return now }),
	}
	claims := &gcpCSClaims{}
	_, err = jwt.ParseWithClaims(token, claims, kf.Keyfunc, parserOpts...)
	if err != nil && errors.Is(err, jwt.ErrTokenUnverifiable) && v.shouldRefetchJWKS(v.cacheKey()) {
		if kf2, err2 := v.getOrCreateKeyfunc(ctx, client); err2 == nil {
			claims = &gcpCSClaims{}
			_, err = jwt.ParseWithClaims(token, claims, kf2.Keyfunc, parserOpts...)
		} else {
			slog.DebugContext(ctx, "GCP Confidential Space JWKS re-fetch after key rotation failed", "err", err2)
		}
	}
	if err != nil {
		if errors.Is(err, jwt.ErrTokenUnverifiable) {
			result.CertChainErr = fmt.Errorf("signing key %q not found in Google Confidential Space JWKS: %w", result.KeyID, err)
		}
		result.SignatureErr = fmt.Errorf("RS256 signature verification failed: %w", err)
		return nil, err
	}
	result.OnlineVerified = true
	return claims, nil
}

func populateGCPCSResultFields(claims *gcpCSClaims, result *GCPCSVerifyResult) {
	result.Issuer = claims.Issuer
	result.Audience = append([]string(nil), claims.Audience...)
	result.HWModel = claims.HWModel
	result.SWName = claims.SWName
	result.SWVersion = append([]string(nil), claims.SWVersion...)
	result.DbgStat = claims.DbgStat
	if claims.SecBoot != nil {
		result.SecBoot = *claims.SecBoot
	}
	if claims.ExpiresAt != nil {
		result.ExpiresAt = claims.ExpiresAt.Time
	}
	if claims.Submods != nil {
		if claims.Submods.ConfidentialSpace != nil &&
			claims.Submods.ConfidentialSpace.MonitoringEnabled != nil &&
			claims.Submods.ConfidentialSpace.MonitoringEnabled.Memory != nil {
			result.MemoryMonitoring = *claims.Submods.ConfidentialSpace.MonitoringEnabled.Memory
		}
		if claims.Submods.Container != nil {
			result.ImageDigest = claims.Submods.Container.ImageDigest
			result.ImageReference = claims.Submods.Container.ImageReference
		}
		if claims.Submods.GCE != nil {
			result.InstanceName = claims.Submods.GCE.InstanceName
			result.Zone = claims.Submods.GCE.Zone
			result.ProjectID = claims.Submods.GCE.ProjectID
		}
	}
}

func validateGCPCSClaims(claims *gcpCSClaims, policy *GCPCSPolicy, defaultIssuer string, now time.Time, result *GCPCSVerifyResult) {
	expectedIssuer := policy.Issuer
	if expectedIssuer == "" {
		expectedIssuer = defaultIssuer
	}
	if expectedIssuer == "" {
		expectedIssuer = DefaultGCPCSIssuer
	}

	if claims.ExpiresAt == nil {
		result.ClaimsErr = errors.New("JWT missing required exp claim")
		return
	}
	if !claims.ExpiresAt.After(now) {
		result.ClaimsErr = fmt.Errorf("JWT expired at %s (now=%s)", claims.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		return
	}
	if claims.NotBefore != nil && claims.NotBefore.After(now.Add(gcpCSJWTLeeway)) {
		result.ClaimsErr = fmt.Errorf("JWT not valid until %s (now=%s)", claims.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
		return
	}
	if subtle.ConstantTimeCompare([]byte(claims.Issuer), []byte(expectedIssuer)) != 1 {
		result.ClaimsErr = fmt.Errorf("unexpected JWT issuer %q; expected %q", claims.Issuer, expectedIssuer)
		return
	}
	if policy.ExpectedAudience != "" && !containsExactCT(policy.ExpectedAudience, claims.Audience) {
		result.ClaimsErr = fmt.Errorf("expected audience %q not in JWT aud %v", policy.ExpectedAudience, []string(claims.Audience))
		return
	}
	if claims.Submods == nil || claims.Submods.Container == nil {
		result.ClaimsErr = errors.New("JWT missing submods.container claims")
		return
	}
	if !isValidSHA256Digest(claims.Submods.Container.ImageDigest) {
		result.ClaimsErr = fmt.Errorf("invalid submods.container.image_digest %q", claims.Submods.Container.ImageDigest)
		return
	}
	if strings.TrimSpace(claims.Submods.Container.ImageReference) == "" {
		result.ClaimsErr = errors.New("JWT missing submods.container.image_reference")
		return
	}
}

func checkGCPCSDebugAndHardware(claims *gcpCSClaims, result *GCPCSVerifyResult) {
	switch {
	case claims.DbgStat != "disabled-since-boot":
		result.DebugEnabled = true
		result.DebugDetail = fmt.Sprintf("gateway Confidential Space dbgstat is %q (expected disabled-since-boot)", claims.DbgStat)
	case result.MemoryMonitoring:
		result.DebugEnabled = true
		result.DebugDetail = "gateway Confidential Space memory monitoring is enabled (must be false)"
	default:
		result.DebugDetail = "gateway dbgstat=disabled-since-boot, memory monitoring disabled (production Confidential Space)"
	}

	switch {
	case claims.SWName != "CONFIDENTIAL_SPACE":
		result.HWModelErr = fmt.Errorf("unexpected swname %q (expected CONFIDENTIAL_SPACE)", claims.SWName)
	case claims.SecBoot == nil || !*claims.SecBoot:
		result.HWModelErr = errors.New("secure boot is not enabled (secboot must be true)")
	case !supportedGCPCSHWModels[claims.HWModel]:
		result.HWModelErr = fmt.Errorf("unsupported confidential hardware model %q", claims.HWModel)
	}
}

func checkGCPCSMeasurement(claims *gcpCSClaims, policy *GCPCSPolicy, offline bool, result *GCPCSVerifyResult) {
	if claims.Submods == nil || claims.Submods.Container == nil {
		result.MeasurementChecked = true
		result.MeasurementErr = errors.New("JWT missing submods.container claims")
		return
	}
	digest := strings.ToLower(strings.TrimSpace(claims.Submods.Container.ImageDigest))
	imageRef := strings.TrimSpace(claims.Submods.Container.ImageReference)

	if policy.ExpectedImageRepoPrefix != "" && !matchesRepoPrefix(imageRef, policy.ExpectedImageRepoPrefix) {
		result.MeasurementChecked = true
		result.MeasurementErr = fmt.Errorf("gateway image_reference %q does not match expected repository %q", imageRef, policy.ExpectedImageRepoPrefix)
		return
	}
	if policy.ReleaseFetchErr != nil && len(policy.ExpectedImageDigests) == 0 {
		if offline {
			return
		}
		result.MeasurementChecked = true
		result.MeasurementErr = fmt.Errorf("fetch release policy: %w", policy.ReleaseFetchErr)
		return
	}
	if len(policy.ExpectedImageDigests) == 0 && len(policy.ExpectedImageReferences) == 0 {
		return
	}

	result.MeasurementChecked = true
	if len(policy.ExpectedImageDigests) > 0 && !containsFoldCT(digest, policy.ExpectedImageDigests) {
		result.MeasurementErr = fmt.Errorf("gateway image_digest %s not in policy allowlist", digest)
		return
	}
	if len(policy.ExpectedImageReferences) > 0 && !containsExactCT(imageRef, policy.ExpectedImageReferences) {
		result.MeasurementErr = fmt.Errorf("gateway image_reference %q not in policy allowlist", imageRef)
		return
	}

	source := policy.PolicySource
	if source == "" {
		source = "policy allowlist"
	}
	result.MeasurementDetail = fmt.Sprintf("gateway image digest %s matches %s", truncDigest(digest), source)
}

func checkGCPCSBinding(claims *gcpCSClaims, nonce Nonce, peerCertSHA256 string, result *GCPCSVerifyResult) {
	if result.SignatureErr != nil {
		result.ReportDataBindingErr = fmt.Errorf("JWT signature not verified; eat_nonce binding untrusted: %w", result.SignatureErr)
		return
	}
	var zero Nonce
	if subtle.ConstantTimeCompare(nonce[:], zero[:]) == 1 {
		result.ReportDataBindingErr = errors.New("empty challenge nonce")
		return
	}
	if !containsFoldCT(nonce.Hex(), claims.EatNonce) {
		result.ReportDataBindingErr = fmt.Errorf("challenge nonce %s... not committed in JWT eat_nonce", nonce.HexPrefix())
		return
	}
	certLower := strings.ToLower(strings.TrimSpace(peerCertSHA256))
	if !isHexSHA256(certLower) {
		result.ReportDataBindingErr = errors.New("missing or malformed live TLS leaf certificate SHA-256")
		return
	}
	committed := make([]string, 0, len(claims.EatNonce)+2)
	if claims.TLSCertSHA256 != "" {
		committed = append(committed, claims.TLSCertSHA256)
	}
	if claims.WorkloadTLSCertSHA256 != "" {
		committed = append(committed, claims.WorkloadTLSCertSHA256)
	}
	committed = append(committed, claims.EatNonce...)
	if !containsFoldCT(certLower, committed) {
		result.ReportDataBindingErr = fmt.Errorf("live TLS leaf certificate SHA-256 %s... is not committed in JWT eat_nonce", prefixHex(certLower))
		return
	}
	result.ReportDataBindingDetail = fmt.Sprintf("Confidential Space eat_nonce binds client nonce and TLS leaf cert SHA-256 (%s...)", prefixHex(certLower))
}

func checkGCPCSTCB(claims *gcpCSClaims, result *GCPCSVerifyResult) {
	if claims.TDX != nil {
		result.TCBStatus = claims.TDX.GCPAttesterTCBStatus
		result.TCBDate = claims.TDX.GCPAttesterTCBDate
		result.TCBEvalDataNum = claims.TDX.TCBEvaluationDataNumber
		switch result.TCBStatus {
		case "UpToDate", "SWHardeningNeeded":
			result.TCBErr = nil
		case "":
			result.TCBErr = errors.New("GCP TDX TCB status missing")
		default:
			result.TCBErr = fmt.Errorf("GCP TDX TCB status %q is not current", result.TCBStatus)
		}
		return
	}
	if claims.HWModel == "GCP_INTEL_TDX" {
		result.TCBErr = errors.New("GCP_INTEL_TDX JWT is missing tdx TCB status claims")
	}
}

func (v *GCPCSVerifier) cacheKey() string {
	if v.jwksURL != "" {
		return v.jwksURL
	}
	return v.oidcDiscoveryURL
}

func (v *GCPCSVerifier) getOrCreateKeyfunc(ctx context.Context, client *http.Client) (keyfunc.Keyfunc, error) {
	key := v.cacheKey()
	v.mu.RLock()
	if entry, ok := v.cache[key]; ok && time.Since(entry.createdAt) < v.cacheTTL {
		v.mu.RUnlock()
		return entry.kf, nil
	}
	v.mu.RUnlock()

	val, err, _ := v.group.Do(key, func() (any, error) {
		return v.fetchAndCacheJWKS(ctx, key, client)
	})
	if err != nil {
		return nil, err
	}
	kf, ok := val.(keyfunc.Keyfunc)
	if !ok {
		return nil, fmt.Errorf("GCP CS JWKS singleflight returned unexpected type %T", val)
	}
	return kf, nil
}

func (v *GCPCSVerifier) fetchAndCacheJWKS(ctx context.Context, cacheKey string, client *http.Client) (keyfunc.Keyfunc, error) {
	v.mu.RLock()
	if entry, ok := v.cache[cacheKey]; ok && time.Since(entry.createdAt) < v.cacheTTL {
		v.mu.RUnlock()
		return entry.kf, nil
	}
	v.mu.RUnlock()

	if client == nil {
		client = tlsct.NewHTTPClient(30 * time.Second)
	}

	jwksURL := v.jwksURL
	if jwksURL == "" {
		var err error
		jwksURL, err = v.discoverJWKSURL(ctx, client)
		if err != nil {
			return nil, err
		}
	}

	body, err := fetchGCPCSBoundedGET(ctx, client, jwksURL, "JWKS")
	if err != nil {
		return nil, err
	}
	kf, err := keyfunc.NewJWKSetJSON(body)
	if err != nil {
		return nil, fmt.Errorf("parse Google Confidential Space JWKS: %w", err)
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if _, exists := v.cache[cacheKey]; !exists && len(v.cache) >= maxJWKSInstances {
		var oldestKey string
		var oldestTime time.Time
		for k, e := range v.cache {
			if oldestKey == "" || e.createdAt.Before(oldestTime) {
				oldestKey, oldestTime = k, e.createdAt
			}
		}
		delete(v.cache, oldestKey)
	}
	v.cache[cacheKey] = &jwksEntry{kf: kf, createdAt: time.Now()}
	return kf, nil
}

func (v *GCPCSVerifier) discoverJWKSURL(ctx context.Context, client *http.Client) (string, error) {
	if v.oidcDiscoveryURL == "" {
		return "", errors.New("no OIDC discovery URL or JWKS URL configured")
	}
	body, err := fetchGCPCSBoundedGET(ctx, client, v.oidcDiscoveryURL, "OIDC discovery")
	if err != nil {
		return "", err
	}
	var doc gcpCSOIDCConfig
	if _, _, err := jsonstrict.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("parse OIDC discovery document: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(doc.Issuer), []byte(v.expectedIssuer)) != 1 {
		return "", fmt.Errorf("OIDC discovery issuer %q does not match expected %q", doc.Issuer, v.expectedIssuer)
	}
	if err := validateDiscoveredJWKSURI(v.oidcDiscoveryURL, doc.JWKSURI); err != nil {
		return "", err
	}
	if len(doc.IDTokenSigningAlgValuesSupported) > 0 && !containsExactCT("RS256", doc.IDTokenSigningAlgValuesSupported) {
		return "", fmt.Errorf("OIDC discovery does not advertise RS256: %v", doc.IDTokenSigningAlgValuesSupported)
	}
	return doc.JWKSURI, nil
}

func validateDiscoveredJWKSURI(discoveryURL, jwksURI string) error {
	jwksParsed, err := url.Parse(jwksURI)
	if err != nil || jwksParsed.Scheme != "https" || jwksParsed.Host == "" {
		return fmt.Errorf("invalid OIDC discovery jwks_uri %q: must be an absolute https URL", jwksURI)
	}
	if discoveryURL == DefaultGCPCSOIDCDiscoveryURL {
		host := strings.ToLower(jwksParsed.Hostname())
		if host != "www.googleapis.com" && host != "confidentialcomputing.googleapis.com" {
			return fmt.Errorf("unexpected Google Confidential Space JWKS host %q", jwksParsed.Host)
		}
		return nil
	}
	discParsed, err := url.Parse(discoveryURL)
	if err != nil || subtle.ConstantTimeCompare([]byte(strings.ToLower(jwksParsed.Host)), []byte(strings.ToLower(discParsed.Host))) != 1 {
		return fmt.Errorf("OIDC discovery jwks_uri host %q does not match discovery host", jwksParsed.Host)
	}
	return nil
}

func fetchGCPCSBoundedGET(ctx context.Context, client *http.Client, targetURL, label string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("build %s request: %w", label, err)
	}
	tlsct.SetUserAgent(req)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", label, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxGCPCSMetadataSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", label, err)
	}
	if len(body) > maxGCPCSMetadataSize {
		return nil, fmt.Errorf("%s response exceeds %d-byte limit", label, maxGCPCSMetadataSize)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s returned HTTP %d: %s", label, resp.StatusCode, truncate(string(body), 200))
	}
	return body, nil
}

func (v *GCPCSVerifier) shouldRefetchJWKS(cacheKey string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	entry, ok := v.cache[cacheKey]
	if !ok {
		return true
	}
	if time.Since(entry.createdAt) < v.cooldown {
		return false
	}
	delete(v.cache, cacheKey)
	return true
}

func containsExactCT(value string, allowed []string) bool {
	if value == "" {
		return false
	}
	vb := []byte(value)
	for _, entry := range allowed {
		if subtle.ConstantTimeCompare(vb, []byte(entry)) == 1 {
			return true
		}
	}
	return false
}

func matchesRepoPrefix(imageRef, repoPrefix string) bool {
	return strings.HasPrefix(imageRef, repoPrefix+":") || strings.HasPrefix(imageRef, repoPrefix+"@")
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func isValidSHA256Digest(s string) bool {
	hexPart, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	if !ok {
		return false
	}
	return isHexSHA256(hexPart)
}

func truncDigest(d string) string {
	if len(d) <= 23 {
		return d
	}
	return d[:23] + "..."
}

// NormalizeImageDigest validates and normalizes a container image digest of the
// form "sha256:<64-hex>" into lowercase canonical form.
func NormalizeImageDigest(value string) (string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(value))
	if !isValidSHA256Digest(trimmed) {
		return "", fmt.Errorf("invalid sha256 image digest %q (expected sha256:<64-hex>)", value)
	}
	return trimmed, nil
}
