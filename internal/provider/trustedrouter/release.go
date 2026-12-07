package trustedrouter

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/tlsct"
)

const maxReleaseManifestSize = 256 << 10 // 256 KiB

type releaseManifest struct {
	Platform                string             `json:"platform"`
	ImageDigest             string             `json:"image_digest"`
	ImageReference          string             `json:"image_reference"`
	AcceptedImageDigests    []string           `json:"accepted_image_digests,omitempty"`
	AcceptedImageReferences []string           `json:"accepted_image_references,omitempty"`
	AttestationIssuer       string             `json:"attestation_issuer"`
	AttestationAudience     string             `json:"attestation_audience"`
	APIBaseURL              string             `json:"api_base_url,omitempty"`
	Commit                  string             `json:"commit,omitempty"`
	SourceCommit            string             `json:"source_commit,omitempty"`
	SourceRepo              string             `json:"source_repo,omitempty"`
	SourceRepositories      map[string]string  `json:"source_repositories,omitempty"`
	ReleaseState            string             `json:"release_state,omitempty"`
	ReleasedBy              string             `json:"released_by,omitempty"`
	Compliance              map[string]string  `json:"compliance,omitempty"`
	DataPolicy              *releaseDataPolicy `json:"data_policy,omitempty"`
	Receipts                *releaseReceipts   `json:"receipts,omitempty"`
	TLS                     *releaseTLS        `json:"tls,omitempty"`
}

type releaseDataPolicy struct {
	ClientTelemetryContentFree bool   `json:"client_telemetry_content_free,omitempty"`
	ClientTelemetryDisclosure  string `json:"client_telemetry_disclosure,omitempty"`
	ControlPlanePromptAccess   bool   `json:"control_plane_prompt_access,omitempty"`
	PromptOutputStorage        bool   `json:"prompt_output_storage,omitempty"`
}

type releaseReceipts struct {
	AcceptedSpecs []string          `json:"accepted_specs,omitempty"`
	Algorithms    []string          `json:"algorithms,omitempty"`
	Delivery      map[string]string `json:"delivery,omitempty"`
	Documentation string            `json:"documentation,omitempty"`
	KeyCommitment string            `json:"key_commitment,omitempty"`
	KeyLog        string            `json:"key_log,omitempty"`
	Spec          string            `json:"spec,omitempty"`
}

type releaseTLS struct {
	Hostname string `json:"hostname,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

// FetchReleasePolicy downloads and strictly validates TrustedRouter's HTTPS
// release manifest (default: https://trust.trustedrouter.com/gcp-release.json).
func FetchReleasePolicy(ctx context.Context, client *http.Client, releaseURL string) (attestation.GCPCSPolicy, error) {
	if releaseURL == "" {
		releaseURL = DefaultTrustReleaseURL
	}
	parsedURL, err := url.Parse(releaseURL)
	if err != nil || parsedURL.Scheme != "https" || parsedURL.Host == "" {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: invalid release policy URL %q (must be https)", releaseURL)
	}
	if client == nil {
		client = tlsct.NewHTTPClient(30 * time.Second)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseURL, http.NoBody)
	if err != nil {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: build release policy request: %w", err)
	}
	provider.SetUserAgent(req)

	resp, err := client.Do(req)
	if err != nil {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: fetch release policy %s: %w", releaseURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseManifestSize+1))
	if err != nil {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: read release policy: %w", err)
	}
	if len(body) > maxReleaseManifestSize {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: release policy exceeds %d-byte limit", maxReleaseManifestSize)
	}
	if resp.StatusCode != http.StatusOK {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: release policy returned HTTP %d: %s", resp.StatusCode, provider.Truncate(string(body), 200))
	}

	return ParseReleasePolicy(body, releaseURL)
}

// ParseReleasePolicy validates a gcp-release.json payload and extracts the
// accepted container image digests, audience, and issuer.
func ParseReleasePolicy(body []byte, releaseURL string) (attestation.GCPCSPolicy, error) {
	var manifest releaseManifest
	if _, _, err := jsonstrict.UnmarshalWarn(body, &manifest, "trustedrouter gcp-release manifest"); err != nil {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: parse release policy: %w", err)
	}
	if manifest.Platform != "gcp-confidential-space" {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: unexpected release platform %q", manifest.Platform)
	}
	if subtle.ConstantTimeCompare([]byte(manifest.AttestationIssuer), []byte(attestation.DefaultGCPCSIssuer)) != 1 {
		return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: unexpected release attestation_issuer %q", manifest.AttestationIssuer)
	}
	audience := strings.TrimSpace(manifest.AttestationAudience)
	if audience == "" {
		return attestation.GCPCSPolicy{}, errors.New("trustedrouter: release policy missing attestation_audience")
	}

	rawDigests := make([]string, 0, len(manifest.AcceptedImageDigests)+1)
	if manifest.ImageDigest != "" {
		rawDigests = append(rawDigests, manifest.ImageDigest)
	}
	rawDigests = append(rawDigests, manifest.AcceptedImageDigests...)

	seen := make(map[string]struct{}, len(rawDigests))
	digests := make([]string, 0, len(rawDigests))
	for _, raw := range rawDigests {
		norm, err := attestation.NormalizeImageDigest(raw)
		if err != nil {
			return attestation.GCPCSPolicy{}, fmt.Errorf("trustedrouter: release policy digest: %w", err)
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			digests = append(digests, norm)
		}
	}
	if len(digests) == 0 {
		return attestation.GCPCSPolicy{}, errors.New("trustedrouter: release policy contains no accepted image digests")
	}
	slices.Sort(digests)

	sourceLabel := formatReleaseSource(releaseURL)
	return attestation.GCPCSPolicy{
		Issuer:                  manifest.AttestationIssuer,
		ExpectedAudience:        audience,
		ExpectedImageDigests:    digests,
		ExpectedImageRepoPrefix: ExpectedImageRepoPrefix,
		PolicySource:            sourceLabel,
	}, nil
}

// BuildPolicy constructs the Confidential Space verification policy. When the
// operator configured gateway_image_digest_allow, those pinned digests govern
// verification both online and offline. Otherwise online mode fetches the HTTPS
// release manifest and fails closed if it is unavailable.
func BuildPolicy(
	ctx context.Context,
	client *http.Client,
	releaseURL string,
	gwPolicy attestation.MeasurementPolicy,
	offline bool,
) *attestation.GCPCSPolicy {
	if gwPolicy.HasImageDigestPolicy() {
		digests := make([]string, 0, len(gwPolicy.ImageDigestAllow))
		for d := range gwPolicy.ImageDigestAllow {
			digests = append(digests, d)
		}
		slices.Sort(digests)
		return &attestation.GCPCSPolicy{
			Issuer:                  attestation.DefaultGCPCSIssuer,
			ExpectedAudience:        DefaultAudience,
			ExpectedImageDigests:    digests,
			ExpectedImageRepoPrefix: ExpectedImageRepoPrefix,
			PolicySource:            "configured gateway_image_digest_allow policy",
		}
	}

	base := &attestation.GCPCSPolicy{
		Issuer:                  attestation.DefaultGCPCSIssuer,
		ExpectedAudience:        DefaultAudience,
		ExpectedImageRepoPrefix: ExpectedImageRepoPrefix,
	}
	if offline {
		return base
	}
	pol, err := FetchReleasePolicy(ctx, client, releaseURL)
	if err != nil {
		base.ReleaseFetchErr = err
		return base
	}
	return &pol
}

func formatReleaseSource(releaseURL string) string {
	const note = " (HTTPS manifest; not Sigstore-signed)"
	if u, err := url.Parse(releaseURL); err == nil && u.Host != "" {
		return u.Host + u.Path + note
	}
	return "trust.trustedrouter.com/gcp-release.json" + note
}
