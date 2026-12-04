// Package trustedrouter implements attestation, release policy loading,
// request preparation, and model listing for TrustedRouter
// (https://api.trustedrouter.com).
//
// TrustedRouter exposes Google Cloud Confidential Space gateway attestation:
//
//	GET {base_url}/attestation?nonce={hex}
//
// The endpoint returns a compact RS256 OIDC EAT/JWT signed by Google's
// Confidential Space attestation service. The JWT's eat_nonce array commits to
// both the client challenge nonce and the SHA-256 of the gateway's live TLS
// leaf certificate DER.
//
// The JWT attests only the TrustedRouter gateway CVM. It carries no evidence
// about the downstream model provider that executes inference. Therefore
// ParseAttestationResponse populates only the gateway fields on
// attestation.RawAttestation and leaves the core model-host fields empty.
package trustedrouter

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
)

const (
	// attestationPath is the TrustedRouter Confidential Space attestation endpoint.
	attestationPath = "/attestation"

	// DefaultBaseURL is TrustedRouter's production API origin.
	DefaultBaseURL = "https://api.trustedrouter.com"

	// DefaultTrustReleaseURL is TrustedRouter's HTTPS release manifest listing
	// accepted gateway container image digests.
	DefaultTrustReleaseURL = "https://trust.trustedrouter.com/gcp-release.json"

	// DefaultAudience is the expected JWT aud claim for TrustedRouter's
	// production Confidential Space gateway.
	DefaultAudience = "quill-cloud"

	// ExpectedImageRepoPrefix is the Artifact Registry repository prefix for
	// TrustedRouter's Confidential Space gateway container images.
	ExpectedImageRepoPrefix = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi"

	// maxAttestationBodySize bounds the raw Confidential Space JWT response.
	maxAttestationBodySize = 1 << 20 // 1 MiB
)

// stringOrSlice decodes a JSON claim that RFC 7519 or EAT permits as either a
// single string or an array of strings (aud, eat_nonce).
type stringOrSlice []string

func (s *stringOrSlice) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*s = stringOrSlice{single}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return fmt.Errorf("expected string or []string: %w", err)
	}
	*s = stringOrSlice(many)
	return nil
}

// attestationResponse models the JSON claims payload of a Google Cloud
// Confidential Space OIDC EAT/JWT returned by GET /attestation.
type attestationResponse struct {
	Iss                   string        `json:"iss"`
	Sub                   string        `json:"sub,omitempty"`
	Aud                   stringOrSlice `json:"aud"`
	Exp                   int64         `json:"exp"`
	Iat                   int64         `json:"iat,omitempty"`
	Nbf                   int64         `json:"nbf,omitempty"`
	EatNonce              stringOrSlice `json:"eat_nonce"`
	EatProfile            string        `json:"eat_profile,omitempty"`
	SecBoot               *bool         `json:"secboot"`
	OEMID                 int64         `json:"oemid,omitempty"`
	HWModel               string        `json:"hwmodel"`
	SWName                string        `json:"swname"`
	SWVersion             []string      `json:"swversion,omitempty"`
	AttesterTCB           []string      `json:"attester_tcb,omitempty"`
	DbgStat               string        `json:"dbgstat"`
	Submods               *csSubmods    `json:"submods"`
	TDX                   *csTDXClaims  `json:"tdx,omitempty"`
	GoogleServiceAccounts []string      `json:"google_service_accounts,omitempty"`
	TLSCertSHA256         string        `json:"tls_cert_sha256,omitempty"`
	WorkloadTLSCertSHA256 string        `json:"workload_tls_cert_sha256,omitempty"`
}

type csSubmods struct {
	ConfidentialSpace *csPlatformSubmod  `json:"confidential_space,omitempty"`
	Container         *csContainerSubmod `json:"container"`
	GCE               *csGCESubmod       `json:"gce,omitempty"`
}

type csPlatformSubmod struct {
	SupportAttributes []string            `json:"support_attributes,omitempty"`
	MonitoringEnabled *csMonitoringClaims `json:"monitoring_enabled,omitempty"`
}

type csMonitoringClaims struct {
	Memory *bool `json:"memory,omitempty"`
}

type csContainerSubmod struct {
	ImageReference string            `json:"image_reference"`
	ImageDigest    string            `json:"image_digest"`
	RestartPolicy  string            `json:"restart_policy,omitempty"`
	ImageID        string            `json:"image_id,omitempty"`
	EnvOverride    map[string]string `json:"env_override,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Args           []string          `json:"args,omitempty"`
	CmdOverride    []string          `json:"cmd_override,omitempty"`
}

type csGCESubmod struct {
	Zone          string `json:"zone,omitempty"`
	ProjectID     string `json:"project_id,omitempty"`
	ProjectNumber string `json:"project_number,omitempty"`
	InstanceName  string `json:"instance_name,omitempty"`
	InstanceID    string `json:"instance_id,omitempty"`
}

type csTDXClaims struct {
	GCPAttesterTCBStatus    string `json:"gcp_attester_tcb_status"`
	GCPAttesterTCBDate      string `json:"gcp_attester_tcb_date,omitempty"`
	TCBEvaluationDataNumber int    `json:"tcb_evaluation_data_number,omitempty"`
}

// Attester fetches Google Cloud Confidential Space JWTs from TrustedRouter's
// /attestation endpoint and records the live TLS leaf certificate identity.
type Attester struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

// NewAttester returns a TrustedRouter Attester configured with baseURL and apiKey.
func NewAttester(baseURL, apiKey string, offline ...bool) *Attester {
	return &Attester{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		client:  config.NewAttestationClient(len(offline) > 0 && offline[0]),
	}
}

// SetClient replaces the HTTP client used for attestation fetches.
func (a *Attester) SetClient(c *http.Client) { a.client = c }

// CloseIdleConnections releases idle HTTP connections on the attester's client.
func (a *Attester) CloseIdleConnections() {
	if a.client != nil {
		a.client.CloseIdleConnections()
	}
}

// FetchAttestation retrieves a fresh Confidential Space JWT bound to nonce and
// records the live TLS leaf certificate SHA-256 and SPKI fingerprint.
func (a *Attester) FetchAttestation(ctx context.Context, _ string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	endpoint := a.baseURL + attestationPath + "?nonce=" + url.QueryEscape(nonce.Hex())

	var peerCertSHA256 string
	fetchCtx := provider.WithPeerCertSHA256(ctx, &peerCertSHA256)
	body, peerSPKI, err := provider.FetchAttestationWithTLS(fetchCtx, a.client, endpoint, a.apiKey, maxAttestationBodySize)
	if err != nil {
		return nil, fmt.Errorf("trustedrouter: %w", err)
	}
	if peerSPKI == "" || peerCertSHA256 == "" {
		return nil, errors.New("trustedrouter: attestation response did not provide a TLS peer certificate")
	}

	raw, err := ParseAttestationResponse(body, nonce)
	if err != nil {
		return nil, err
	}
	raw.GatewayCSCertSHA256 = peerCertSHA256

	authority, err := tlsct.HTTPSOriginAuthority(a.baseURL)
	if err != nil {
		return nil, fmt.Errorf("trustedrouter: derive transport authority: %w", err)
	}

	// Set the SPKI transport pin only when the live leaf certificate SHA-256 is
	// committed in the JWT claims. Cryptographic authentication of those claims
	// is enforced by GCPCSVerifier before any traffic is authorized.
	if certCommittedInJWT(raw.GatewayCSJWT, peerCertSHA256) {
		raw.TransportTLSAuthority = authority
		raw.TransportTLSFingerprint = peerSPKI
	}
	return raw, nil
}

// ParseAttestationResponse parses a compact Google Cloud Confidential Space JWT
// returned by TrustedRouter's /attestation endpoint into gateway fields on
// attestation.RawAttestation.
func ParseAttestationResponse(body []byte, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, errors.New("trustedrouter: empty attestation response")
	}
	if len(trimmed) > maxAttestationBodySize {
		return nil, fmt.Errorf("trustedrouter: attestation JWT exceeds %d-byte limit", maxAttestationBodySize)
	}

	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return nil, fmt.Errorf("trustedrouter: expected 3-segment compact JWT, got %d segment(s)", len(parts))
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[0]); err != nil {
		return nil, fmt.Errorf("trustedrouter: decode JWT header: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("trustedrouter: decode JWT payload: %w", err)
	}

	var ar attestationResponse
	unknown, missing, err := jsonstrict.Unmarshal(payloadBytes, &ar)
	if err != nil {
		return nil, fmt.Errorf("trustedrouter: parse Confidential Space JWT claims: %w", err)
	}

	matchedNonce := matchNonce(ar.EatNonce, nonce)

	// TEEHardware stays empty because the JWT attests only the gateway CVM,
	// never the downstream model host.
	raw := &attestation.RawAttestation{
		BackendFormat:    attestation.FormatGCPCS,
		Nonce:            matchedNonce,
		NonceSource:      "client",
		GatewayNonceHex:  matchedNonce,
		GatewayCSJWT:     trimmed,
		GatewayCSHWModel: ar.HWModel,
		UnknownFields:    unknown,
		MissingFields:    missing,
		RawBody:          body,
	}
	if ar.Submods != nil {
		if ar.Submods.Container != nil {
			raw.GatewayCSImageDigest = ar.Submods.Container.ImageDigest
			raw.GatewayCSImageRef = ar.Submods.Container.ImageReference
		}
		if ar.Submods.GCE != nil {
			raw.GatewayCSInstanceName = ar.Submods.GCE.InstanceName
			raw.GatewayCSZone = ar.Submods.GCE.Zone
		}
	}
	return raw, nil
}

func matchNonce(eatNonce []string, want attestation.Nonce) string {
	wantLower := []byte(strings.ToLower(want.Hex()))
	for _, entry := range eatNonce {
		cand := strings.ToLower(strings.TrimSpace(entry))
		if subtle.ConstantTimeCompare([]byte(cand), wantLower) == 1 {
			return cand
		}
	}
	return ""
}

func certCommittedInJWT(rawJWT, peerCertSHA256 string) bool {
	parts := strings.Split(strings.TrimSpace(rawJWT), ".")
	if len(parts) != 3 {
		return false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var ar attestationResponse
	if _, _, err := jsonstrict.Unmarshal(payloadBytes, &ar); err != nil {
		return false
	}
	target := []byte(strings.ToLower(strings.TrimSpace(peerCertSHA256)))
	if len(target) != 64 {
		return false
	}
	candidates := make([]string, 0, len(ar.EatNonce)+2)
	if ar.TLSCertSHA256 != "" {
		candidates = append(candidates, ar.TLSCertSHA256)
	}
	if ar.WorkloadTLSCertSHA256 != "" {
		candidates = append(candidates, ar.WorkloadTLSCertSHA256)
	}
	candidates = append(candidates, ar.EatNonce...)
	for _, c := range candidates {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(c))), target) == 1 {
			return true
		}
	}
	return false
}
