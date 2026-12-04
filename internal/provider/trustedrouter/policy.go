package trustedrouter

import (
	"errors"

	"github.com/13rac1/teep/internal/attestation"
)

// InapplicableFactors returns factors that do not apply to TrustedRouter's
// Google Cloud Confidential Space gateway attestation format. Core model-host
// TEE, GPU, and E2EE factors remain applicable and fail honestly as allowed
// failures (TrustedRouterDefaultAllowFail) because TrustedRouter attests only
// the gateway, not the downstream model host.
func InapplicableFactors() attestation.InapplicableFactors {
	return attestation.InapplicableFactors{
		attestation.FactorComposeBinding:       "Google Confidential Space attests a single OCI container digest, not a dstack app_compose manifest",
		attestation.FactorEventLogIntegrity:    "Google Confidential Space OIDC JWT does not expose raw UEFI event logs",
		attestation.FactorSigstoreVerify:       "TrustedRouter publishes an HTTPS release manifest (gcp-release.json), not Sigstore DSSE bundles",
		attestation.FactorSigstoreCode:         "TrustedRouter publishes an HTTPS release manifest (gcp-release.json), not Sigstore DSSE bundles",
		attestation.FactorNVSwitchBinding:      "TrustedRouter attests only its CPU gateway; no GPU or NVSwitch evidence is supplied",
		attestation.FactorBuildTransparency:    "TrustedRouter gateway release digests are published via HTTPS manifest, not Rekor",
		attestation.FactorComponentRecognition: "TrustedRouter has no compose or Sigstore component policy",
		attestation.FactorProviderSigner:       "TrustedRouter has no Sigstore signer policy",
		attestation.FactorComponentSignature:   "TrustedRouter has no Sigstore component signature policy",
	}
}

// SupplyChainPolicy returns NoSupplyChainPolicy() because TrustedRouter uses
// an HTTPS container-digest manifest rather than compose/Rekor or Sigstore
// bundles.
func SupplyChainPolicy() *attestation.SupplyChainPolicy {
	return attestation.NoSupplyChainPolicy()
}

// ReportDataVerifier implements provider.ReportDataVerifier for TrustedRouter.
// TrustedRouter does not supply raw Intel TDX or AMD SEV-SNP quotes; binding
// is verified over Confidential Space JWT eat_nonce claims by
// attestation.GCPCSVerifier.
type ReportDataVerifier struct{}

// NewReportDataVerifier returns a fail-closed ReportDataVerifier sentinel.
func NewReportDataVerifier() *ReportDataVerifier { return &ReportDataVerifier{} }

// VerifyReportData always returns an error because TrustedRouter verifies
// gateway binding through GCPCSVerifier, never raw hardware REPORTDATA.
func (*ReportDataVerifier) VerifyReportData([64]byte, *attestation.RawAttestation, attestation.Nonce) (string, error) {
	return "", errors.New("trustedrouter verifies Confidential Space JWT eat_nonce via GCPCSVerifier, not raw hardware REPORTDATA")
}
