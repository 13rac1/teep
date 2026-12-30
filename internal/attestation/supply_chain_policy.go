package attestation

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/13rac1/teep/internal/tlsct"
)

// TinfoilComponentResult holds per-component Tinfoil Sigstore verification.
type TinfoilComponentResult struct {
	Repo             string
	SigstoreVerified bool
	SigstoreErr      error

	// OIDCIssuer and SAN are the verified Fulcio signer identity from the
	// Sigstore DSSE bundle (SEE: tinfoil.SignerIdentity). Populated only
	// when SigstoreVerified is true; compared against the component's
	// policy entry by tinfoilVerifySignerIdentity.
	OIDCIssuer string
	SAN        string
}

// TinfoilSupplyChainResult holds the results of Tinfoil-specific Sigstore
// supply chain verification and code/hardware measurement comparison.
// Nil for non-Tinfoil providers.
type TinfoilSupplyChainResult struct {
	// Components are the per-repository Sigstore verification results for
	// the Tinfoil GitHub repositories whose release bundles were verified
	// or attempted for this attestation.
	Components []TinfoilComponentResult

	// SigstoreVerified is true when the Sigstore DSSE bundle was fetched
	// and cryptographically verified for the provider's repo.
	SigstoreVerified bool
	SigstoreDetail   string
	SigstoreErr      error

	// CodeMatch is true when code measurements from the Sigstore predicate
	// match the live enclave measurements.
	CodeMatch       bool
	CodeMatchDetail string
	CodeMatchErr    error

	// HWMatch is the matched hardware measurement entry ID (TDX only).
	// Empty when not applicable (SEV-SNP) or when no match found.
	HWMatch    string
	HWMatchErr error

	// GPUHashBound is true when GPU evidence hash was verified in REPORTDATA.
	GPUHashBound bool

	// NVSwitchHashBound is true when NVSwitch evidence hash was verified in
	// REPORTDATA. Only set for multi-GPU Hopper configs with NVLink.
	NVSwitchHashBound bool

	// NVSwitchExpected is true when the GPU topology requires NVSwitch
	// evidence (8-GPU Hopper). When true and NVSwitchHashBound is false,
	// the NVSwitch evidence hash did not match the raw JSON bytes
	// (server-side bug), but the REPORTDATA hash was still verified using
	// the reported hash value.
	NVSwitchExpected bool

	// TDXPolicyErr is the combined error from Tinfoil-specific TDX policy checks.
	// Nil when platform is SEV-SNP or all checks pass.
	TDXPolicyErr    error
	TDXPolicyDetail string

	// OfflineSkipped is true when --offline skipped the online Tinfoil Sigstore
	// fetch while still computing local checks (GPU/NVSwitch binding and TDX
	// policy).
	OfflineSkipped bool
}

// ComposeBindingResult holds the outcome of verifying the app_compose → MRConfigID binding.
type ComposeBindingResult struct {
	// Checked is true when AppCompose was present and verification was attempted.
	Checked bool
	// Err is non-nil when the binding check failed.
	Err error
}

// composeOnlyGateway reports whether every image in the inventory is a pinned
// gateway image pre-classified as ComposeBindingOnly, with no lookups pending.
func (in *ReportInput) composeOnlyGateway() bool {
	if len(in.Inventory.Images) == 0 || len(in.Inventory.Batches) != 0 || len(in.Rekor) != 0 || len(in.Sigstore) != 0 || in.Inventory.Err != nil {
		return false
	}
	for _, img := range in.Inventory.Images {
		rule := img.Rule
		if rule == nil && in.SupplyChainPolicy != nil {
			rule = in.SupplyChainPolicy.LookupForTier(img.Repository, true)
		}
		if !img.Gateway || img.Digest == "" || rule == nil || rule.Provenance != ComposeBindingOnly {
			return false
		}
	}
	return true
}

// finishComposeHostFactor ensures gateway-only compose checks cannot satisfy an
// inference-host supply-chain factor, while preserving any gateway failure
// detail.
func finishComposeHostFactor(in *ReportInput, f FactorResult) []FactorResult {
	if in.Raw != nil && in.Raw.BackendFormat == FormatACI1 {
		if f.Status == Fail && in.composeOnlyGateway() {
			f.Detail = "ACI/1 publishes no image digests for the inference host. Gateway images require only compose binding."
		} else if f.Status != Fail {
			f.Detail = "ACI/1 publishes no image digests for the inference host. Gateway assessment: " + f.Detail
			f.Status = Fail
		}
		return []FactorResult{f}
	}
	if in.SupplyChainPolicy != nil && len(in.SupplyChainPolicy.ModelRepoNames()) > 0 && len(in.Inventory.Repos(false)) == 0 && len(in.Inventory.Repos(true)) > 0 {
		if f.Status != Fail {
			f.Detail = "no attested model component images extracted from inference host compose. Gateway assessment: " + f.Detail
			f.Status = Fail
		}
	}
	return []FactorResult{f}
}

// ---------------------------------------------------------------------------
// Tier 3: Supply Chain & Channel Integrity evaluators
// ---------------------------------------------------------------------------

func evalTLSKeyBinding(in *ReportInput) []FactorResult {
	if in.ProviderUsesTLSBinding {
		if _, err := tlsct.NewTransportIdentity(in.Raw.TransportTLSAuthority, in.Raw.TransportTLSFingerprint); err != nil {
			return factor(TierSupplyChain, FactorTLSKeyBinding, Fail,
				"provider declares TLS binding but derived transport identity is invalid: "+err.Error())
		}
		return factor(TierSupplyChain, FactorTLSKeyBinding, Pass,
			"TLS transport SPKI bound to attestation")
	}

	switch {
	case in.Raw.TLSFingerprint != "":
		fpPreview := in.Raw.TLSFingerprint
		if len(fpPreview) > 16 {
			fpPreview = fpPreview[:16] + "..."
		}
		return factor(TierSupplyChain, FactorTLSKeyBinding, Pass,
			fmt.Sprintf("TLS certificate SPKI bound to attestation (%s)", fpPreview))
	case in.Raw.SigningKey != "":
		return factor(TierSupplyChain, FactorTLSKeyBinding, Skip,
			"provider uses E2EE key exchange; TLS binding not applicable")
	default:
		return factor(TierSupplyChain, FactorTLSKeyBinding, Fail,
			"no TLS certificate binding in attestation")
	}
}
func evalCPUGPUChain(in *ReportInput) []FactorResult {
	if in.TinfoilSC != nil && in.TinfoilSC.GPUHashBound {
		return factor(TierSupplyChain, FactorCPUGPUChain, Pass,
			"GPU evidence hash verified in REPORTDATA")
	}
	return factor(TierSupplyChain, FactorCPUGPUChain, Fail, "CPU-GPU attestation not bound")
}
func evalNVSwitchBinding(in *ReportInput) []FactorResult {
	if in.TinfoilSC == nil {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Skip,
			"Tinfoil supply chain not verified")
	}
	if !in.TinfoilSC.GPUHashBound {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Skip,
			"no GPU evidence; NVSwitch check not applicable")
	}
	if in.TinfoilSC.NVSwitchHashBound {
		return factor(TierSupplyChain, FactorNVSwitchBinding, Pass,
			"NVSwitch evidence hash verified in REPORTDATA")
	}
	if in.TinfoilSC.NVSwitchExpected {
		// NVSwitch was expected (8-GPU Hopper) but the evidence hash did
		// not match the raw JSON bytes. This is a server-side bug (JSON
		// re-encoding), but the REPORTDATA hash was still verified using
		// the reported hash value. Fail closed for the NVSwitch binding
		// factor since the evidence hash binding is broken.
		return factor(TierSupplyChain, FactorNVSwitchBinding, Fail,
			"NVSwitch evidence hash mismatch (server-side JSON re-encoding bug)")
	}
	// GPUHashBound but no NVSwitch — topology doesn't require it (< 8 GPUs
	// or Blackwell-only). This is a successful verification outcome: the
	// GPU topology was validated and NVSwitch is correctly absent.
	return factor(TierSupplyChain, FactorNVSwitchBinding, Pass,
		"NVSwitch not required for this GPU topology (verified absent)")
}
func evalMeasuredModelWeights(in *ReportInput) []FactorResult {
	// Tinfoil: dm-verity root hash is part of the Sigstore-verified code
	// measurement. If Sigstore + code measurements pass, model weights are
	// transitively authenticated via the dm-verity chain.
	if in.TinfoilSC != nil && in.TinfoilSC.SigstoreVerified && in.TinfoilSC.CodeMatch && hasCoreQuote(in) {
		return factor(TierSupplyChain, FactorMeasuredWeights, Pass,
			"model weights transitively authenticated via Sigstore + dm-verity code measurements")
	}
	return factor(TierSupplyChain, FactorMeasuredWeights, Fail, "no model weight hashes")
}
func evalBuildTransparencyLog(in *ReportInput) []FactorResult {
	if in.TinfoilSC != nil {
		return []FactorResult{tinfoilBuildTransparencyResult(in.TinfoilSC)}
	}

	scPolicy := in.SupplyChainPolicy
	if scPolicy.IsNoSupplyChainSurface() {
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
			Detail: "provider has no supply chain policy to enforce (reviewed decision)"})
	}
	if scPolicy == nil && hasComposeSupplyChainData(in) {
		// Supply chain data with no policy fails closed rather than N/A
		// (SEE: NoSupplyChainSurface).
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
			Detail: "supply chain data is present but no policy is configured"})
	}

	if len(in.Rekor) == 0 {
		return finishComposeHostFactor(in, buildTransparencyNoRekor(in, scPolicy))
	}

	if detail := missingSigner(in); detail != "" {
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail, Detail: detail})
	}
	return finishComposeHostFactor(in, rekorProvenanceResult(in, scPolicy))
}

// hasComposeSupplyChainData reports whether raw attestation processing
// extracted docker-compose supply chain evidence (component repos, Rekor
// provenance, or a compose hash), independent of whether a policy is
// configured to validate it. The supply chain dispatchers use it to fail
// closed on data-with-no-policy while keeping no-data NotApplicable.
func hasComposeSupplyChainData(in *ReportInput) bool {
	return len(in.Inventory.Images) > 0 ||
		len(in.Rekor) > 0 ||
		(in.Raw != nil && in.Raw.ComposeHash != "")
}

// tinfoilBuildTransparencyResult reports the build_transparency_log factor for
// a Tinfoil result. The SigstoreVerified and SigstoreErr scalars describe the
// first repo only, so this checks every component as well: a later component
// that failed must not report Pass here (SEE: tinfoilComponentsVerified).
func tinfoilBuildTransparencyResult(sc *TinfoilSupplyChainResult) FactorResult {
	f := FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency}
	if sc.SigstoreErr != nil {
		f.Status = Fail
		f.Detail = fmt.Sprintf("Tinfoil Sigstore supply chain verification failed: %v", sc.SigstoreErr)
		return f
	}
	if !sc.SigstoreVerified {
		f.Status = Fail
		f.Detail = "Tinfoil Sigstore DSSE bundle not verified"
		return f
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		f.Status = Fail
		f.Detail = fmt.Sprintf("Tinfoil component %q failed Sigstore verification: %v", repo, err)
		return f
	}
	if !tinfoilComponentsVerified(sc) {
		f.Status = Fail
		f.Detail = "Tinfoil supply chain components not verified"
		return f
	}
	f.Status = Pass
	if sc.SigstoreDetail != "" {
		f.Detail = sc.SigstoreDetail
	} else {
		f.Detail = "Tinfoil Sigstore DSSE bundle verified"
	}
	return f
}

// Check both tiers before applying the shared component_recognition policy.
// A missing inference host must not hide unrecognized gateway services.
func checkComponentRepoPolicy(in *ReportInput, policy *SupplyChainPolicy) (FactorResult, bool) {
	modelRepos := in.Inventory.Repos(false)
	gatewayRepos := in.Inventory.Repos(true)
	model, modelOK := recognizeRepositories("model", modelRepos, policy.AllowedInModel)
	result := FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Pass, Detail: model}
	gatewayOK := true
	if policy.HasGatewayImages() && (in.GatewayTDX != nil || in.GatewaySEV != nil) {
		var gateway string
		gateway, gatewayOK = recognizeRepositories("gateway", gatewayRepos, policy.AllowedInGateway)
		result.Detail += ". " + gateway
	} else if len(gatewayRepos) > 0 {
		gatewayOK = false
		result.Detail += ". unexpected gateway components without applicable gateway evidence and policy"
	}
	if !modelOK || !gatewayOK {
		result.Status = Fail
	}
	return result, result.Status == Fail
}

func recognizeRepositories(tier string, repos []string, allowed func(string) bool) (string, bool) {
	if len(repos) == 0 {
		return "no attested " + tier + " component repositories extracted from compose", false
	}
	var unknown []string
	for _, repo := range repos {
		if !allowed(repo) {
			unknown = append(unknown, repo)
		}
	}
	if len(unknown) > 0 {
		return fmt.Sprintf("%s component repositories not recognized %q", tier, unknown), false
	}
	return fmt.Sprintf("%d %s component(s) recognized", len(repos), tier), true
}

// buildTransparencyNoRekor handles the build_transparency_log factor when
// no Rekor provenance is available.
func buildTransparencyNoRekor(in *ReportInput, scPolicy *SupplyChainPolicy) FactorResult {
	if scPolicy != nil {
		if !scPolicy.HasSignedComponents() {
			return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
				Detail: "all configured components are compose-binding-only; no transparency log required"}
		}
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
			Detail: "no Rekor provenance fetched for attested component digests"}
	}
	if in.Raw != nil && in.Raw.ComposeHash != "" {
		hashPreview := in.Raw.ComposeHash
		if len(hashPreview) > 8 {
			hashPreview = hashPreview[:8] + "..."
		}
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Skip,
			Detail: fmt.Sprintf("compose hash present (%s) but no Rekor provenance fetched", hashPreview)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
		Detail: "no build transparency log"}
}

// rekorEntryKind is the classification of a single Rekor provenance entry.
type rekorEntryKind int

const (
	rekorFulcio      rekorEntryKind = iota // Fulcio-signed provenance
	rekorSigstore                          // Sigstore presence only
	rekorComposeOnly                       // Compose-bound component; no Rekor proof expected
	rekorFailed                            // policy violation or unexpected signer
)

// classifyRekorEntry classifies a single Rekor entry against the supply chain
// policy. On rekorFailed, failDetail is the error message. On rekorFulcio,
// commitDetail is populated for the first verified entry.
func classifyRekorEntry(r *RekorProvenance, img *ImageProvenance, imageRepo string, scPolicy *SupplyChainPolicy) (kind rekorEntryKind, failDetail string) {
	if img != nil && img.Provenance == ComposeBindingOnly {
		return rekorComposeOnly, ""
	}
	if r.Err != nil {
		return rekorFailed, fmt.Sprintf("component %q: Rekor provenance fetch failed: %v", imageRepo, r.Err)
	}

	switch {
	case img != nil && img.Provenance == FulcioSigned:
		if detail, failed := verifyFulcioEntry(r, img, imageRepo); failed {
			return rekorFailed, detail
		}
		if !r.HasCert {
			return rekorSigstore, ""
		}
		return rekorFulcio, ""

	case img != nil:
		if img.Provenance == SigstorePresent && img.KeyFingerprint != "" && r.KeyFingerprint != "" {
			if detail, failed := verifyKeyFingerprint(r, img, imageRepo); failed {
				return rekorFailed, detail
			}
		}
		return rekorSigstore, ""

	case scPolicy == nil:
		if !r.HasCert {
			return rekorSigstore, ""
		}
		if r.OIDCIssuer != "https://token.actions.githubusercontent.com" {
			return rekorFailed, "unexpected OIDC issuer: " + r.OIDCIssuer
		}
		return rekorFulcio, ""

	default:
		if !r.HasCert {
			return rekorSigstore, ""
		}
		if r.OIDCIssuer != "https://token.actions.githubusercontent.com" {
			return rekorFailed, "unexpected OIDC issuer: " + r.OIDCIssuer
		}
		return rekorFulcio, ""
	}
}

// rekorProvenanceResult verifies Rekor provenance entries against the supply
// chain policy.
func rekorProvenanceResult(in *ReportInput, scPolicy *SupplyChainPolicy) FactorResult {
	var fulcioMatches int
	var sigstorePresent int
	var setVerified int
	var inclusionVerified int
	var composeOnly int
	var detail string

	for i := range in.Rekor {
		r := &in.Rekor[i]
		imageRepo := in.Inventory.repositoryFor(r.batch, r.Digest)
		img := in.Inventory.ruleFor(r.batch, r.Digest, scPolicy)

		kind, failDetail := classifyRekorEntry(r, img, imageRepo, scPolicy)
		switch kind {
		case rekorFailed:
			return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail, Detail: failDetail}
		case rekorComposeOnly:
			composeOnly++
		case rekorFulcio:
			if r.SETErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification failed: %v", imageRepo, r.SETErr)}
			}
			if !r.SETVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification did not succeed", imageRepo)}
			}
			if r.InclusionErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification failed: %v", imageRepo, r.InclusionErr)}
			}
			if !r.InclusionVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification did not succeed", imageRepo)}
			}
			setVerified++
			inclusionVerified++
			fulcioMatches++
			if detail == "" {
				detail = formatRekorCommitDetail(r)
			}
		case rekorSigstore:
			if r.SETErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification failed for Sigstore entry: %v", imageRepo, r.SETErr)}
			}
			if !r.SETVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor SET verification did not succeed for Sigstore entry", imageRepo)}
			}
			if r.InclusionErr != nil {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification failed for Sigstore entry: %v", imageRepo, r.InclusionErr)}
			}
			if !r.InclusionVerified {
				return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: Fail,
					Detail: fmt.Sprintf("component %q: Rekor inclusion proof verification did not succeed for Sigstore entry", imageRepo)}
			}
			setVerified++
			inclusionVerified++
			sigstorePresent++
		}
	}
	if fulcioMatches+sigstorePresent == 0 && composeOnly > 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency, Status: NotApplicable,
			Detail: fmt.Sprintf("%d compose-binding-only component(s); no transparency log required", composeOnly)}
	}

	return formatBuildTransparencyResult(scPolicy, fulcioMatches, sigstorePresent, setVerified, inclusionVerified, len(in.Rekor), detail)
}

// verifyKeyFingerprint compares a Rekor entry's raw signing key fingerprint
// against the policy's pinned KeyFingerprint in constant time.
func verifyKeyFingerprint(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	if r.KeyFingerprint == "" {
		return fmt.Sprintf("component %q: missing signing key fingerprint", imageRepo), true
	}
	fpGot, errG := hex.DecodeString(r.KeyFingerprint)
	fpWant, errW := hex.DecodeString(img.KeyFingerprint)
	if errG != nil || errW != nil || subtle.ConstantTimeCompare(fpGot, fpWant) != 1 {
		return fmt.Sprintf("component %q: unexpected signing key fingerprint %s (expected %s)",
			imageRepo, truncHex(r.KeyFingerprint), truncHex(img.KeyFingerprint)), true
	}
	return "", false
}

// verifyFulcioIdentity checks a Fulcio certificate's SAN URI against
// OIDCIdentities, OIDCIdentity, or WorkflowPattern.
func verifyFulcioIdentity(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	subject := strings.TrimSpace(r.SubjectURI)
	switch {
	case len(img.OIDCIdentities) > 0:
		if !containsFoldCT(subject, img.OIDCIdentities) {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected one of %v)", imageRepo, r.SubjectURI, img.OIDCIdentities), true
		}
	case img.OIDCIdentity != "":
		if subtle.ConstantTimeCompare(
			[]byte(strings.ToLower(subject)),
			[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIdentity))),
		) != 1 {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected %q)", imageRepo, r.SubjectURI, img.OIDCIdentity), true
		}
	case img.WorkflowPattern != "":
		re, err := regexp.Compile(img.WorkflowPattern)
		if err != nil {
			return fmt.Sprintf("component %q: invalid workflow pattern %q: %v", imageRepo, img.WorkflowPattern, err), true
		}
		if !re.MatchString(subject) {
			return fmt.Sprintf("component %q: unexpected OIDC identity %q (expected pattern %q)", imageRepo, r.SubjectURI, img.WorkflowPattern), true
		}
	}
	return "", false
}

// hasFulcioIdentityPolicy reports whether img constrains the Fulcio SAN URI.
func hasFulcioIdentityPolicy(img *ImageProvenance) bool {
	return img.OIDCIdentity != "" || len(img.OIDCIdentities) > 0 || img.WorkflowPattern != ""
}

// verifyFulcioEntry checks a single Rekor entry against a FulcioSigned policy.
// When an entry has a raw key (no X.509 cert) and the policy also pins a static
// KeyFingerprint, it verifies that static key instead. Returns (detail, true) on failure.
func verifyFulcioEntry(r *RekorProvenance, img *ImageProvenance, imageRepo string) (string, bool) {
	if r.SignatureErr != nil && !img.NoDSSE {
		return fmt.Sprintf("component %q: DSSE envelope signature verification failed: %v", imageRepo, r.SignatureErr), true
	}
	if !r.HasCert && r.HasNonFulcioCert {
		return fmt.Sprintf("component %q: expected Fulcio certificate but entry has non-Fulcio X.509 cert (no OIDC issuer OID)", imageRepo), true
	}
	if !r.HasCert {
		if img.KeyFingerprint != "" {
			return verifyKeyFingerprint(r, img, imageRepo)
		}
		return fmt.Sprintf("component %q: expected Fulcio certificate but entry has raw key", imageRepo), true
	}
	if subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(strings.TrimSpace(r.OIDCIssuer))),
		[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIssuer))),
	) != 1 {
		return fmt.Sprintf("component %q: unexpected OIDC issuer %q (expected %q)", imageRepo, r.OIDCIssuer, img.OIDCIssuer), true
	}
	if detail, failed := verifyFulcioIdentity(r, img, imageRepo); failed {
		return detail, true
	}
	repoID := strings.TrimSpace(r.SourceRepo)
	repoURL := strings.TrimSpace(r.SourceRepoURL)
	if !containsFold(repoID, img.SourceRepos) && !containsFold(repoURL, img.SourceRepos) {
		return fmt.Sprintf("component %q: unexpected source repo %q (expected %v)", imageRepo, repoID, img.SourceRepos), true
	}
	return "", false
}

// formatRekorCommitDetail formats a commit summary from a Rekor provenance entry.
func formatRekorCommitDetail(r *RekorProvenance) string {
	commit := r.SourceCommit
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return fmt.Sprintf("%s@%s, %s", r.SourceRepo, commit, r.RunnerEnv)
}

// formatBuildTransparencyResult produces the final factor result for
// build_transparency_log after processing all Rekor entries.
func formatBuildTransparencyResult(scPolicy *SupplyChainPolicy, fulcioMatches, sigstorePresent, setVerified, inclusionVerified, rekorCount int, detail string) FactorResult {
	f := FactorResult{Tier: TierSupplyChain, Name: FactorBuildTransparency}
	logVerify := ""
	if setVerified > 0 || inclusionVerified > 0 {
		verifiedCount := fulcioMatches + sigstorePresent
		logVerify = fmt.Sprintf("; Rekor checks: SET %d/%d, inclusion %d/%d",
			setVerified, verifiedCount,
			inclusionVerified, verifiedCount)
	}
	switch {
	case scPolicy != nil && fulcioMatches > 0 && sigstorePresent > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) with matching Fulcio certificate claims; %d present in Sigstore (%s%s)",
			fulcioMatches, sigstorePresent, detail, logVerify)
	case scPolicy != nil && fulcioMatches > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) with matching Fulcio certificate claims (%s%s)", fulcioMatches, detail, logVerify)
	case scPolicy != nil && sigstorePresent > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d component(s) present in Sigstore (no Fulcio provenance%s)", sigstorePresent, logVerify)
	case fulcioMatches > 0:
		f.Status = Pass
		f.Detail = fmt.Sprintf("%d/%d component(s) have matching Fulcio certificate claims (%s%s)", fulcioMatches, rekorCount, detail, logVerify)
	default:
		f.Status = Skip
		f.Detail = "all components signed with raw keys (no Fulcio build provenance)"
	}
	return f
}

func evalComponentRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilComponentRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return factor(TierSupplyChain, FactorComponentRecognition, NotApplicable,
			"provider has no supply chain policy to enforce (reviewed decision)")
	case in.SupplyChainPolicy != nil:
		return []FactorResult{evalComposeComponentRecognition(in)}
	case hasComposeSupplyChainData(in):
		return factor(TierSupplyChain, FactorComponentRecognition, Fail,
			"supply chain data is present but no policy is configured")
	default:
		return factor(TierSupplyChain, FactorComponentRecognition, NotApplicable,
			"provider has no component supply chain policy")
	}
}

func evalComposeComponentRecognition(in *ReportInput) FactorResult {
	result, _ := checkComponentRepoPolicy(in, in.SupplyChainPolicy)
	return result
}

// evalTinfoilComponentRecognition checks that every Tinfoil supply chain
// component repo has an explicit Images entry in policy.
//
// DANGER: list-only by design — adding the OrgSigner fallback here, or
// enforcing this factor for Tinfoil, turns an unlisted org-signed repo
// from a WARN into a block (SEE: OrgSignerPolicy; guarded by
// TestTinfoilOrgSignerWarnNotBlock).
func evalTinfoilComponentRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
			Detail: "no Tinfoil supply chain component repos recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		if policy.Lookup(repo) == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil component repo %q not recognized by supply chain policy", repo)}
		}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentRecognition, Status: Pass,
		Detail: fmt.Sprintf("%d Tinfoil component repo(s) recognized (%s)",
			len(repos), strings.Join(repos, ", "))}
}

func evalProviderSignerRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilProviderSignerRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "provider has no supply chain policy to enforce (reviewed decision)"})
	case in.SupplyChainPolicy != nil:
		return finishComposeHostFactor(in, evalComposeProviderSignerRecognition(in))
	case hasComposeSupplyChainData(in):
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "supply chain data is present but no policy is configured"})
	default:
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "provider has no signer supply chain policy"})
	}
}

// evalTinfoilProviderSignerRecognition checks that every Tinfoil component
// resolves to a policy entry (explicit, or built from the OrgSigner rule —
// SEE: tinfoilPolicyImage) marked provider-wide trusted, that its Sigstore
// verification succeeded, and that its attested Fulcio signer identity
// matches the entry. A repo outside both the Images list and the OrgSigner
// rule is an unknown signer and fails.
func evalTinfoilProviderSignerRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "no Tinfoil signer component repos recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		img := tinfoilPolicyImage(policy, repo)
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil repo %q matches neither the supply chain policy nor its provider org signer rule", repo)}
		}
		if !img.ProviderSignerTrusted {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil repo %q is not marked provider-wide trusted in policy", repo)}
		}
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil signer for %q not verified: %v", repo, err)}
	}
	if !tinfoilComponentsVerified(sc) {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "Tinfoil signer not verified"}
	}
	if repo, err := tinfoilSignerIdentityErr(sc, policy); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil signer for %q rejected by policy: %v", repo, err)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Pass,
		Detail: "Tinfoil signer recognized for " + strings.Join(repos, ", ")}
}

// missingSigner returns the first component without a provenance result.
// The Sigstore lookup can fail independently of either signer requirement.
func missingSigner(in *ReportInput) string {
	return missingComponent(in, "signer", func(batch int, digest string) bool {
		for i := range in.Rekor {
			r := &in.Rekor[i]
			if r.batch == batch && subtle.ConstantTimeCompare([]byte(digest), []byte(r.Digest)) == 1 {
				return true
			}
		}
		return false
	})
}

func missingComponent(in *ReportInput, evidence string, found func(int, string) bool) string {
	for _, img := range in.Inventory.Images {
		if img.Digest == "" {
			return fmt.Sprintf("service %q has no image digest", img.Service)
		}
	}
	for batch, group := range in.Inventory.Batches {
		for _, digest := range slices.Sorted(maps.Keys(group.Repositories)) {
			repo := group.Repositories[digest]
			rule := in.Inventory.ruleFor(batch, digest, in.SupplyChainPolicy)
			if rule != nil && rule.Provenance == ComposeBindingOnly {
				continue
			}
			if !found(batch, digest) {
				return fmt.Sprintf("missing %s evidence for component %q", evidence, repo)
			}
		}
	}
	return ""
}

func evalComposeProviderSignerRecognition(in *ReportInput) FactorResult {
	scPolicy := in.SupplyChainPolicy
	if !scPolicy.HasSignedComponents() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "no signed components expected by supply chain policy"}
	}
	if len(in.Rekor) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
			Detail: "no Rekor provenance available for provider signer recognition"}
	}
	if detail := missingSigner(in); detail != "" {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail, Detail: detail}
	}
	checked := 0
	for i := range in.Rekor {
		r := &in.Rekor[i]
		repo, failure := componentRepoForDigest(in, r, FactorProviderSigner)
		if failure != nil {
			return *failure
		}
		img := in.Inventory.ruleFor(r.batch, r.Digest, scPolicy)
		if img != nil && img.Provenance == ComposeBindingOnly {
			continue
		}
		img, prohibited := resolveComposeSignerPolicy(scPolicy, repo, img, r, in.Inventory.isGateway(r.batch, r.Digest))
		if prohibited {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("component %q is not permitted in this tier", repo)}
		}
		checked++
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("component %q has no provider-wide signer policy", repo)}
		}
		if !scPolicy.TrustedProviderSigner(img) {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail,
				Detail: fmt.Sprintf("component %q signer is not trusted provider-wide", repo)}
		}
		if detail, failed := verifyComponentSignature(r, img, repo, true); failed {
			return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Fail, Detail: detail}
		}
	}
	if checked == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: NotApplicable,
			Detail: "no signed components present in attested compose"}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorProviderSigner, Status: Pass,
		Detail: fmt.Sprintf("%d component signer(s) recognized provider-wide", checked)}
}

func evalComponentSignatureRecognition(in *ReportInput) []FactorResult {
	switch {
	case in.TinfoilSC != nil:
		return []FactorResult{evalTinfoilComponentSignatureRecognition(in.TinfoilSC, in.SupplyChainPolicy)}
	case in.SupplyChainPolicy.IsNoSupplyChainSurface():
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "provider has no supply chain policy to enforce (reviewed decision)"})
	case in.SupplyChainPolicy != nil:
		return finishComposeHostFactor(in, evalComposeComponentSignatureRecognition(in))
	case hasComposeSupplyChainData(in):
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "supply chain data is present but no policy is configured"})
	default:
		return finishComposeHostFactor(in, FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "provider has no component signature policy"})
	}
}

// evalTinfoilComponentSignatureRecognition checks that every Tinfoil
// component resolves to a policy entry (explicit, or built from the
// OrgSigner rule), that its Sigstore verification succeeded, and that its
// attested signer identity matches the entry's OIDC issuer and workflow
// pattern.
func evalTinfoilComponentSignatureRecognition(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) FactorResult {
	repos := tinfoilComponentRepos(sc)
	if len(repos) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "no Tinfoil component signature policy target recorded"}
	}
	if policy == nil || policy.IsNoSupplyChainSurface() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "Tinfoil supply chain policy not configured"}
	}
	for _, repo := range repos {
		if tinfoilPolicyImage(policy, repo) == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
				Detail: fmt.Sprintf("Tinfoil component %q has no recognized signature policy", repo)}
		}
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil component %q signature not verified: %v", repo, err)}
	}
	if !tinfoilComponentsVerified(sc) {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "Tinfoil component signature not verified"}
	}
	if repo, err := tinfoilSignerIdentityErr(sc, policy); err != nil {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: fmt.Sprintf("Tinfoil component %q signature rejected by policy: %v", repo, err)}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Pass,
		Detail: "Tinfoil component signature policy matched for " + strings.Join(repos, ", ")}
}

func evalComposeComponentSignatureRecognition(in *ReportInput) FactorResult {
	scPolicy := in.SupplyChainPolicy
	if !scPolicy.HasSignedComponents() {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "no signed components expected by supply chain policy"}
	}
	if len(in.Rekor) == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
			Detail: "no Rekor provenance available for component signature recognition"}
	}
	if detail := missingSigner(in); detail != "" {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail, Detail: detail}
	}
	checked := 0
	for i := range in.Rekor {
		r := &in.Rekor[i]
		repo, failure := componentRepoForDigest(in, r, FactorComponentSignature)
		if failure != nil {
			return *failure
		}
		img := in.Inventory.ruleFor(r.batch, r.Digest, scPolicy)
		if img != nil && img.Provenance == ComposeBindingOnly {
			continue
		}
		img, prohibited := resolveComposeSignerPolicy(scPolicy, repo, img, r, in.Inventory.isGateway(r.batch, r.Digest))
		if prohibited {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
				Detail: fmt.Sprintf("component %q is not permitted in this tier", repo)}
		}
		checked++
		if img == nil {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail,
				Detail: fmt.Sprintf("component %q has no component-specific signature policy", repo)}
		}
		if detail, failed := verifyComponentSignature(r, img, repo, false); failed {
			return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Fail, Detail: detail}
		}
	}
	if checked == 0 {
		return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: NotApplicable,
			Detail: "no signed components present in attested compose"}
	}
	return FactorResult{Tier: TierSupplyChain, Name: FactorComponentSignature, Status: Pass,
		Detail: fmt.Sprintf("%d component signature policy match(es)", checked)}
}

func componentRepoForDigest(in *ReportInput, r *RekorProvenance, factorName string) (repo string, failure *FactorResult) {
	repo = strings.TrimSpace(in.Inventory.repositoryFor(r.batch, r.Digest))
	if repo != "" {
		return repo, nil
	}
	return "", &FactorResult{Tier: TierSupplyChain, Name: factorName, Status: Fail,
		Detail: fmt.Sprintf("component digest %q has no associated component repo name", r.Digest)}
}

func verifyRekorProof(r *RekorProvenance, repo string) (string, bool) {
	if r.SETErr != nil {
		return fmt.Sprintf("component %q: Rekor SET verification failed: %v", repo, r.SETErr), true
	}
	if !r.SETVerified {
		return fmt.Sprintf("component %q: Rekor SET verification did not succeed", repo), true
	}
	if r.InclusionErr != nil {
		return fmt.Sprintf("component %q: Rekor inclusion proof verification failed: %v", repo, r.InclusionErr), true
	}
	if !r.InclusionVerified {
		return fmt.Sprintf("component %q: Rekor inclusion proof verification did not succeed", repo), true
	}
	return "", false
}

func verifyComponentSignature(r *RekorProvenance, img *ImageProvenance, repo string, requireProviderSigner bool) (string, bool) {
	if r.Err != nil {
		return fmt.Sprintf("component %q: Rekor provenance fetch failed: %v", repo, r.Err), true
	}
	if detail, failed := verifyRekorProof(r, repo); failed {
		return detail, true
	}
	switch img.Provenance {
	case FulcioSigned:
		return verifyFulcioEntry(r, img, repo)
	case SigstorePresent:
		if img.KeyFingerprint == "" {
			if requireProviderSigner {
				return fmt.Sprintf("component %q: Sigstore-present policy has no provider-wide key or signer identity", repo), true
			}
			return "", false
		}
		return verifyKeyFingerprint(r, img, repo)
	default:
		return "", false
	}
}

// tinfoilSignerIdentityErr checks each component's attested Fulcio signer
// identity against its resolved policy entry, returning the first
// mismatching repo and error, or ("", nil) when every component matches.
// It compares identity only; callers check Sigstore verification first
// (tinfoilComponentsVerified / tinfoilComponentVerificationErr).
func tinfoilSignerIdentityErr(sc *TinfoilSupplyChainResult, policy *SupplyChainPolicy) (string, error) {
	for _, c := range sc.Components {
		img := tinfoilPolicyImage(policy, c.Repo)
		if img == nil {
			return c.Repo, errors.New("no supply chain policy entry for component")
		}
		if err := tinfoilVerifySignerIdentity(c, img); err != nil {
			return c.Repo, err
		}
	}
	return "", nil
}

// tinfoilVerifySignerIdentity compares a Tinfoil component's attested
// Fulcio signer identity against its policy entry's OIDC issuer and
// workflow pattern. The pattern is independent of the release tag (SEE:
// GitHubReleaseWorkflowPattern): a known component re-signed under a new
// release tag matches; a signer change, different repo, or unexpected
// workflow file does not.
//
// NOTE: the issuer is a public identity, but teeplint bans
// strings.EqualFold in this package, so it is compared with
// subtle.ConstantTimeCompare like verifyFulcioEntry above.
func tinfoilVerifySignerIdentity(c TinfoilComponentResult, img *ImageProvenance) error {
	if img.OIDCIssuer == "" || img.WorkflowPattern == "" {
		return fmt.Errorf("policy entry for %q is missing an OIDC issuer or workflow pattern", img.Repo)
	}
	if c.OIDCIssuer == "" || c.SAN == "" {
		return errors.New("no verified Fulcio signer identity recorded for component")
	}
	if subtle.ConstantTimeCompare(
		[]byte(strings.ToLower(strings.TrimSpace(c.OIDCIssuer))),
		[]byte(strings.ToLower(strings.TrimSpace(img.OIDCIssuer))),
	) != 1 {
		return fmt.Errorf("unexpected OIDC issuer %q (expected %q)", c.OIDCIssuer, img.OIDCIssuer)
	}
	// Defence in depth: both entry points reject an uncompilable pattern
	// via Validate() before evaluation, so reaching this error means a
	// policy built outside those paths. Fail closed rather than panic.
	re, err := regexp.Compile(img.WorkflowPattern)
	if err != nil {
		return fmt.Errorf("policy entry for %q has invalid workflow pattern %q: %w", img.Repo, img.WorkflowPattern, err)
	}
	if !re.MatchString(c.SAN) {
		return fmt.Errorf("signer identity %q does not match expected workflow pattern %q", c.SAN, img.WorkflowPattern)
	}
	return nil
}

func tinfoilComponentRepos(sc *TinfoilSupplyChainResult) []string {
	repos := make([]string, 0, len(sc.Components))
	for _, component := range sc.Components {
		repos = append(repos, component.Repo)
	}
	return repos
}

// tinfoilComponentsVerified reports whether every recorded component passed
// Sigstore verification. An empty Components slice is unverified; the empty
// loop does not make it verified.
func tinfoilComponentsVerified(sc *TinfoilSupplyChainResult) bool {
	if len(sc.Components) == 0 {
		return false
	}
	for _, component := range sc.Components {
		if !component.SigstoreVerified {
			return false
		}
	}
	return true
}

// tinfoilComponentVerificationErr returns the first component verification
// error, if any. An empty Components slice returns a non-nil error so a
// result with no components is unverified.
func tinfoilComponentVerificationErr(sc *TinfoilSupplyChainResult) (string, error) {
	if len(sc.Components) == 0 {
		return "", errors.New("no supply chain components verified")
	}
	for _, component := range sc.Components {
		if component.SigstoreErr != nil {
			return component.Repo, component.SigstoreErr
		}
	}
	return "", nil
}

// pocErrorDetail gives the report detail for a Proof of Cloud check that
// returned an error. A quorum shortfall gives the counts first, so the
// reader sees that teep could not ask, not that the hardware failed.
func pocErrorDetail(prefix string, r *PoCResult) string {
	if s, ok := errors.AsType[*pocShortfallError](r.Err); ok {
		return fmt.Sprintf("%sProof of Cloud: %v", prefix, s)
	}
	return fmt.Sprintf("%sProof of Cloud query failed: %v", prefix, r.Err)
}

func evalCPUIDRegistry(in *ReportInput) []FactorResult {
	if in.PoC != nil {
		switch {
		case in.PoC.Registered:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Pass,
				fmt.Sprintf("Proof of Cloud: registered (%q)", truncatePoCDiag(in.PoC.Label)))
		case in.PoC.Err != nil:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Skip, pocErrorDetail("", in.PoC))
		default:
			return factor(TierSupplyChain, FactorCPUIDRegistry, Fail,
				"hardware not found in Proof of Cloud registry; paste intel_quote from --capture at proofofcloud.org to verify")
		}
	}
	if in.TDX != nil && in.TDX.PPID != "" {
		return factor(TierSupplyChain, FactorCPUIDRegistry, Skip,
			fmt.Sprintf("PPID extracted (%s...) but offline; use default mode to check Proof of Cloud",
				in.TDX.PPID[:min(8, len(in.TDX.PPID))]))
	}
	if in.Raw.DeviceID != "" {
		idPreview := in.Raw.DeviceID
		if len(idPreview) > 8 {
			idPreview = idPreview[:8] + "..."
		}
		return factor(TierSupplyChain, FactorCPUIDRegistry, Skip,
			fmt.Sprintf("device ID present (%s) but no registry to verify against", idPreview))
	}
	return factor(TierSupplyChain, FactorCPUIDRegistry, Fail, "no CPU ID registry check")
}
func evalComposeBinding(in *ReportInput) []FactorResult {
	switch {
	case in.Raw != nil && in.Raw.BackendFormat == FormatACI1:
		// ACI/1 publishes no compose manifest for the inference host — a
		// permanent structural absence, not evidence that failed to arrive.
		// Fail rather than Skip so the gap stays visible when the factor is
		// waived (a waived Skip never surfaces in the score). The gateway's
		// own manifest is verified by gateway_compose_binding.
		return factor(TierSupplyChain, FactorComposeBinding, Fail,
			"ACI/1 publishes no compose manifest for the inference host; workload composition is not verifiable")
	case in.Compose == nil || !in.Compose.Checked:
		return factor(TierSupplyChain, FactorComposeBinding, Skip, "no app_compose in attestation response")
	case in.Compose.Err != nil:
		return factor(TierSupplyChain, FactorComposeBinding, Fail, fmt.Sprintf("compose binding failed: %v", in.Compose.Err))
	default:
		return factor(TierSupplyChain, FactorComposeBinding, Pass, "sha256(app_compose) matches MRConfigID")
	}
}
func evalSigstoreVerification(in *ReportInput) []FactorResult {
	results := sigstoreCoverage(in)
	if in.Inventory.HasComposeOnly(in.SupplyChainPolicy) {
		results[0].Detail += ". Teep did not request optional lookups for compose-only images. Diagnostics were not refreshed."
	}
	return finishComposeHostFactor(in, results[0])
}

func sigstoreCoverage(in *ReportInput) []FactorResult {
	missing := missingComponent(in, "Sigstore", func(batch int, digest string) bool {
		for i := range in.Sigstore {
			r := &in.Sigstore[i]
			if r.batch == batch && subtle.ConstantTimeCompare([]byte(digest), []byte(r.Digest)) == 1 {
				return true
			}
		}
		return false
	})
	if missing != "" {
		return factor(TierSupplyChain, FactorSigstoreVerify, Fail, missing)
	}
	if len(in.Inventory.Images) > 0 && len(in.Inventory.Batches) == 0 {
		return factor(TierSupplyChain, FactorSigstoreVerify, NotApplicable, "image policy requires compose binding alone")
	}
	if len(in.Sigstore) == 0 {
		return factor(TierSupplyChain, FactorSigstoreVerify, Skip, "no component digests to verify")
	}

	// Each result covers one repository and digest pair. An index match
	// gives no direct Rekor entry for the platform manifest.
	var direct, composeOnly int
	var indexes []string
	for _, r := range in.Sigstore {
		switch {
		case r.OK && r.Index != "":
			indexes = append(indexes, fmt.Sprintf("sha256:%.16s through image index sha256:%.16s, which lists it for linux/amd64", r.Digest, r.Index))
		case r.OK:
			direct++
		default:
			if rule := in.Inventory.ruleFor(r.batch, r.Digest, in.SupplyChainPolicy); rule != nil && rule.Provenance == ComposeBindingOnly {
				composeOnly++
				continue
			}
			return factor(TierSupplyChain, FactorSigstoreVerify, Fail,
				fmt.Sprintf("Sigstore check failed for sha256:%.16s (%s)", r.Digest, r.FailureDetail()))
		}
	}

	detail := fmt.Sprintf("Direct Rekor matches: %d. Image index matches: %d", direct, len(indexes))
	if composeOnly > 0 {
		detail += fmt.Sprintf(". %d covered by compose policy only", composeOnly)
	}
	if len(indexes) > 0 {
		detail += ". " + strings.Join(indexes, "; ")
	}
	return factor(TierSupplyChain, FactorSigstoreVerify, Pass, detail)
}

func evalSigstoreCodeVerified(in *ReportInput) []FactorResult {
	if in.TinfoilSC == nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Skip,
			"Tinfoil supply chain verification not performed")
	}
	if in.TinfoilSC.SigstoreErr != nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			fmt.Sprintf("Sigstore verification failed: %v", in.TinfoilSC.SigstoreErr))
	}
	if !in.TinfoilSC.SigstoreVerified {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			"Sigstore DSSE bundle not verified")
	}
	if in.TinfoilSC.CodeMatchErr != nil {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			fmt.Sprintf("code measurement mismatch: %v", in.TinfoilSC.CodeMatchErr))
	}
	if !in.TinfoilSC.CodeMatch {
		return factor(TierSupplyChain, FactorSigstoreCode, Fail,
			"Sigstore verified but code measurements not compared")
	}
	detail := "Sigstore DSSE bundle verified, code measurements match"
	if in.TinfoilSC.SigstoreDetail != "" {
		detail = in.TinfoilSC.SigstoreDetail
	}
	return factor(TierSupplyChain, FactorSigstoreCode, Pass, detail)
}

func evalEventLogIntegrity(in *ReportInput) []FactorResult {
	if len(in.Raw.EventLog) == 0 {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Skip, "no event log entries in attestation response")
	}
	if in.TDX == nil || in.TDX.ParseErr != nil {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Skip, "no parseable TDX quote; cannot compare RTMRs")
	}

	replayed, err := ReplayEventLog(in.Raw.EventLog)
	if err != nil {
		return factor(TierSupplyChain, FactorEventLogIntegrity, Fail, fmt.Sprintf("event log replay failed: %v", err))
	}

	for i := range 4 {
		if replayed[i] != in.TDX.RTMRs[i] {
			return factor(TierSupplyChain, FactorEventLogIntegrity, Fail,
				fmt.Sprintf("RTMR[%d] mismatch: replayed %s, quote %s",
					i, hex.EncodeToString(replayed[i][:])[:16]+"...",
					hex.EncodeToString(in.TDX.RTMRs[i][:])[:16]+"..."))
		}
	}

	return factor(TierSupplyChain, FactorEventLogIntegrity, Pass,
		fmt.Sprintf("event log replayed (%d entries), all 4 RTMRs match quote", len(in.Raw.EventLog)))
}

// ---------------------------------------------------------------------------
// Supply chain policy types and helpers (unchanged)
// ---------------------------------------------------------------------------

// ProvenanceType describes the expected level of Sigstore/Rekor evidence for
// a supply-chain component.
type ProvenanceType int

const (
	// FulcioSigned means the component must have a Fulcio-issued certificate in
	// Rekor with a matching OIDC issuer and source repository.
	FulcioSigned ProvenanceType = iota
	// SigstorePresent means the component has an entry in the Sigstore
	// transparency log but specific signer identity is not checked (raw-key
	// signatures or third-party Fulcio certs such as alpine or datadog/agent).
	SigstorePresent
	// ComposeBindingOnly means the component is not expected to be in Sigstore.
	// Security relies on the pinned digest in the attested compose manifest.
	ComposeBindingOnly
)

func (p ProvenanceType) String() string {
	switch p {
	case FulcioSigned:
		return "fulcio-signed"
	case SigstorePresent:
		return "sigstore-present"
	case ComposeBindingOnly:
		return "compose-binding-only"
	default:
		return "unknown"
	}
}

// ImageProvenance declares the expected supply chain evidence for a single
// container image repository.
type ImageProvenance struct {
	Repo           string         // normalised image repo (e.g. "datadog/agent")
	ModelTier      bool           // allowed in model compose
	GatewayTier    bool           // allowed in gateway compose
	Provenance     ProvenanceType // expected evidence level
	KeyFingerprint string         // SHA-256 hex of PKIX public key; checked for SigstorePresent and raw-key FulcioSigned entries
	OIDCIssuer     string         // required when Provenance == FulcioSigned
	OIDCIdentity   string         // SAN URI (workflow identity); checked for FulcioSigned
	OIDCIdentities []string       // optional allowlist of SAN URIs; if set, any matching identity is accepted
	SourceRepos    []string       // required when Provenance == FulcioSigned (repo ID and/or URL)
	NoDSSE         bool           // true = ignore DSSE signature errors; the Rekor record lacks the full envelope that verifyDSSESignature needs
	// ProviderSignerTrusted marks this image's signer as trusted provider-wide.
	// FulcioSigned entries with source repo policy and SigstorePresent entries
	// with a key fingerprint are trusted provider-wide by default.
	ProviderSignerTrusted bool
	// WorkflowPattern is the Fulcio SAN identity regex expected for this
	// component (SEE: GitHubReleaseWorkflowPattern). Checked by
	// tinfoilVerifySignerIdentity and by verifyFulcioEntry when OIDCIdentity
	// and OIDCIdentities are empty.
	WorkflowPattern string
}

// GitHubReleaseWorkflowPattern returns the Fulcio SAN identity regex for a
// GitHub Actions release of repo: any workflow file under .github/workflows,
// signed for any git tag. The regex is independent of the release tag.
// SYNC: tinfoil.WorkflowPattern delegates here, and
// tinfoil.SigstoreVerifier.FetchAndVerify enforces the same pattern as its
// Sigstore certificate-identity check at bundle-verification time.
func GitHubReleaseWorkflowPattern(repo string) string {
	return fmt.Sprintf(`^https://github.com/%s/\.github/workflows/[^@]+@refs/tags/[^/]+$`, regexp.QuoteMeta(repo))
}

// OrgSignerPolicy grants provider-signer trust to attested component repos
// that have no per-repo Images entry: a repo that matches RepoPattern, and
// whose verified Fulcio identity contains OIDCIssuer and that repo's own
// release workflow SAN (GitHubReleaseWorkflowPattern), is signed by the
// provider's established identity.
//
// This rule enforces the GH #118 semantics for components that change: a
// component the provider adds passes the enforced signer factors without a
// teep release, and only fails component_recognition (allow-fail for
// providers that use this rule, thus a persistent WARN). A signer outside the
// rule stays an enforced failure. SEE: TestTinfoilOrgSignerWarnNotBlock
// for the guarded invariants.
type OrgSignerPolicy struct {
	// OIDCIssuer is the Fulcio OIDC issuer required of org-signed repos.
	OIDCIssuer string
	// RepoPattern is the regex an attested repo must match for org-level
	// signer trust, e.g. `^tinfoilsh/[A-Za-z0-9._-]+$`.
	// SupplyChainPolicy.Validate rejects a pattern that does not compile.
	RepoPattern string
}

// SupplyChainPolicyMode selects how a SupplyChainPolicy's absence of
// enforceable images should be interpreted.
type SupplyChainPolicyMode int

const (
	// ComposeSupplyChain is the default (zero-value) mode: Images defines the
	// recognized docker-compose component repos, provider-signer trust, and
	// per-component signature policy for a provider whose attestation
	// includes compose data.
	ComposeSupplyChain SupplyChainPolicyMode = iota
	// NoSupplyChainSurface marks a provider reviewed as having no
	// compose/component supply chain policy to enforce: no compose surface
	// at all, a supply chain verified via a separate path, or a real policy
	// deferred as a tracked gap. Construct via NoSupplyChainPolicy(), never
	// a nil policy: Validate rejects nil at startup and evaluation fails
	// closed, because a nil policy once bypassed compose validation without
	// an error (GH #118, commit 766cb3f).
	NoSupplyChainSurface
)

// SupplyChainPolicy defines the allowed container image repos for a provider.
type SupplyChainPolicy struct {
	Images []ImageProvenance
	// Mode selects how this policy is interpreted. The zero value,
	// ComposeSupplyChain, means Images governs compose validation. Use
	// NoSupplyChainPolicy() to construct the explicit NoSupplyChainSurface
	// sentinel.
	Mode SupplyChainPolicyMode
	// OrgSigner, when non-nil, grants provider-signer trust to attested
	// repos with no Images entry (SEE: OrgSignerPolicy). Nil keeps unknown
	// repos an enforced failure.
	OrgSigner *OrgSignerPolicy
}

// NoSupplyChainPolicy returns the sentinel policy for a provider with no
// compose/component supply chain surface (SEE: NoSupplyChainSurface).
func NoSupplyChainPolicy() *SupplyChainPolicy {
	return &SupplyChainPolicy{Mode: NoSupplyChainSurface}
}

// IsNoSupplyChainSurface reports whether p is the NoSupplyChainPolicy
// sentinel. Nil-safe: a nil receiver returns false.
func (p *SupplyChainPolicy) IsNoSupplyChainSurface() bool {
	return p != nil && p.Mode == NoSupplyChainSurface
}

func normalizedPolicyRepo(repo string) string {
	return strings.ToLower(strings.TrimSpace(repo))
}

// Validate rejects missing or ambiguous image policies and invalid
// workflow patterns. Run at provider config/startup so a
// malformed policy fails before any request is served.
func (p *SupplyChainPolicy) Validate() error {
	if p == nil {
		return errors.New("supply chain policy is nil; use NoSupplyChainPolicy() for a provider with no supply chain surface")
	}
	switch p.Mode {
	case NoSupplyChainSurface:
		if len(p.Images) != 0 || p.OrgSigner != nil {
			return errors.New("no supply chain surface conflicts with image or signer policy")
		}
		return nil
	case ComposeSupplyChain:
	default:
		return errors.New("unknown supply chain policy mode")
	}
	if len(p.Images) == 0 {
		return errors.New("supply chain policy has no images configured")
	}
	seen := make(map[string]int, len(p.Images))
	for i := range p.Images {
		repo := normalizedPolicyRepo(p.Images[i].Repo)
		if repo == "" {
			return fmt.Errorf("image[%d] has no repository", i)
		}
		if prev, ok := seen[repo]; ok {
			return fmt.Errorf("image[%d] repeats repository of image[%d]", i, prev)
		}
		seen[repo] = i
		if p.Images[i].WorkflowPattern != "" {
			if _, err := regexp.Compile(p.Images[i].WorkflowPattern); err != nil {
				return fmt.Errorf("image[%d] %q: invalid workflow pattern: %w", i, p.Images[i].Repo, err)
			}
		}
	}
	if p.OrgSigner != nil {
		if p.OrgSigner.OIDCIssuer == "" {
			return errors.New("org signer policy has no OIDC issuer")
		}
		if p.OrgSigner.RepoPattern == "" {
			return errors.New("org signer policy has no repo pattern")
		}
		if _, err := regexp.Compile(p.OrgSigner.RepoPattern); err != nil {
			return fmt.Errorf("org signer policy: invalid repo pattern: %w", err)
		}
	}
	return nil
}

// tinfoilPolicyImage resolves the signer policy entry for a Tinfoil
// component repo: the explicit Images entry when listed, else an entry
// built from the OrgSigner rule, else nil.
func tinfoilPolicyImage(policy *SupplyChainPolicy, repo string) *ImageProvenance {
	if img := policy.Lookup(repo); img != nil {
		return img
	}
	return policy.orgImageFor(repo)
}

// TrustedProviderSigner reports whether img has a signer policy strong enough
// to be treated as provider-wide trust.
func (p *SupplyChainPolicy) TrustedProviderSigner(img *ImageProvenance) bool {
	if img == nil {
		return false
	}
	if img.ProviderSignerTrusted {
		return true
	}
	switch img.Provenance {
	case FulcioSigned:
		return img.OIDCIssuer != "" && hasFulcioIdentityPolicy(img) && len(img.SourceRepos) > 0
	case SigstorePresent:
		return img.KeyFingerprint != ""
	default:
		return false
	}
}

// HasSignedComponents reports whether any component in the policy expects
// transparency-log signature evidence.
func (p *SupplyChainPolicy) HasSignedComponents() bool {
	for i := range p.Images {
		if p.Images[i].Provenance != ComposeBindingOnly {
			return true
		}
	}
	return false
}

// Lookup returns the ImageProvenance entry for repo, or nil. Nil-safe: a
// nil receiver (a teep internal error — Validate rejects nil at startup)
// returns nil, which fails closed downstream as a factor Fail.
func (p *SupplyChainPolicy) Lookup(repo string) *ImageProvenance {
	if p == nil {
		return nil
	}
	v := normalizedPolicyRepo(repo)
	for i := range p.Images {
		if normalizedPolicyRepo(p.Images[i].Repo) == v {
			return &p.Images[i]
		}
	}
	return nil
}

// resolveComposeSignerPolicy returns the tier-scoped signer policy for a
// compose component. When repo is listed in scPolicy but prohibited in the
// requested tier, it returns prohibited=true so callers fail closed instead
// of matching an unrelated signer policy.
func resolveComposeSignerPolicy(scPolicy *SupplyChainPolicy, repo string, img *ImageProvenance, r *RekorProvenance, gateway bool) (rule *ImageProvenance, prohibited bool) {
	if img != nil {
		return img, false
	}
	if scPolicy.Lookup(repo) != nil {
		return nil, true
	}
	return scPolicy.LookupBySignatureForTier(r, gateway), false
}

// LookupBySignatureForTier returns the first policy entry permitted in the
// requested tier whose component-specific signature policy matches r.
func (p *SupplyChainPolicy) LookupBySignatureForTier(r *RekorProvenance, gateway bool) *ImageProvenance {
	if p == nil {
		return nil
	}
	for i := range p.Images {
		img := &p.Images[i]
		if gateway && !img.GatewayTier {
			continue
		}
		if !gateway && !img.ModelTier {
			continue
		}
		if img.Provenance == ComposeBindingOnly {
			continue
		}
		if img.Provenance == SigstorePresent && img.KeyFingerprint == "" {
			continue
		}
		if _, failed := verifyComponentSignature(r, img, img.Repo, false); !failed {
			return img
		}
	}
	return nil
}

// LookupForTier returns the ImageProvenance entry for repo only when it
// permits the requested tier (gateway or model). Nil-safe: a nil receiver
// returns nil, failing closed downstream.
func (p *SupplyChainPolicy) LookupForTier(repo string, gateway bool) *ImageProvenance {
	img := p.Lookup(repo)
	if img == nil {
		return nil
	}
	if gateway {
		if !img.GatewayTier {
			return nil
		}
		return img
	}
	if !img.ModelTier {
		return nil
	}
	return img
}

// AllowedInModel reports whether repo has a policy entry permitting model tier.
func (p *SupplyChainPolicy) AllowedInModel(repo string) bool {
	return p.LookupForTier(repo, false) != nil
}

// AllowedInGateway reports whether repo has a policy entry permitting gateway tier.
func (p *SupplyChainPolicy) AllowedInGateway(repo string) bool {
	return p.LookupForTier(repo, true) != nil
}

// HasGatewayImages reports whether any image in the policy allows gateway tier.
func (p *SupplyChainPolicy) HasGatewayImages() bool {
	for i := range p.Images {
		if p.Images[i].GatewayTier {
			return true
		}
	}
	return false
}

// ModelRepoNames returns model-tier image repository names.
func (p *SupplyChainPolicy) ModelRepoNames() []string {
	var out []string
	for i := range p.Images {
		if p.Images[i].ModelTier {
			out = append(out, p.Images[i].Repo)
		}
	}
	return out
}

// GatewayRepoNames returns gateway-tier image repository names.
func (p *SupplyChainPolicy) GatewayRepoNames() []string {
	var out []string
	for i := range p.Images {
		if p.Images[i].GatewayTier {
			out = append(out, p.Images[i].Repo)
		}
	}
	return out
}

// orgImageFor builds the ImageProvenance entry for repo from the OrgSigner
// rule: the org's OIDC issuer plus the repo's own release workflow SAN
// pattern, so the SAN-to-repo binding checked for listed components holds
// for org-trusted ones too. Returns nil when there is no OrgSigner, repo
// does not match RepoPattern, or the pattern does not compile (fails
// closed; Validate rejects bad patterns at startup).
func (p *SupplyChainPolicy) orgImageFor(repo string) *ImageProvenance {
	if p == nil || p.OrgSigner == nil {
		return nil
	}
	// An empty pattern compiles and matches every string. Reject it here as
	// well as in Validate, so a zero-value OrgSignerPolicy trusts no repo.
	if p.OrgSigner.RepoPattern == "" {
		return nil
	}
	re, err := regexp.Compile(p.OrgSigner.RepoPattern)
	if err != nil || !re.MatchString(strings.TrimSpace(repo)) {
		return nil
	}
	return &ImageProvenance{
		Repo:                  repo,
		Provenance:            FulcioSigned,
		OIDCIssuer:            p.OrgSigner.OIDCIssuer,
		WorkflowPattern:       GitHubReleaseWorkflowPattern(repo),
		ProviderSignerTrusted: true,
	}
}

// before its own checks. A required manager must have a verified quote.
func composeManagerPending(in *ReportInput, name string) []FactorResult {
	switch r := in.ComposeManager; {
	case !requiresManager(in.Raw, in.Compose, &in.Inventory):
		return factor(TierSupplyChain, name, NotApplicable, "no compose manager required")
	case r == nil:
		return factor(TierSupplyChain, name, Fail, "compose_manager_attestation was not verified")
	case r.Err != nil:
		return factor(TierSupplyChain, name, Fail, r.Err.Error())
	case r.Quote.ParseErr != nil:
		return factor(TierSupplyChain, name, Fail, fmt.Sprintf("compose-manager quote did not parse: %v", r.Quote.ParseErr))
	}
	return nil
}

// composeManagerQuoteErr returns why the compose-manager quote does not bind
// its action log to the instance and the client nonce, or nil.
func composeManagerQuoteErr(r *ComposeManagerResult) error {
	q := r.Quote
	switch {
	case q.CertChainErr != nil:
		return fmt.Errorf("compose-manager quote certificate chain: %w", q.CertChainErr)
	case q.SignatureErr != nil:
		return fmt.Errorf("compose-manager quote signature: %w", q.SignatureErr)
	case q.DebugEnabled:
		return errors.New("compose-manager quote has the TD debug bit set")
	case r.MeasurementErr != nil:
		return fmt.Errorf("compose-manager quote does not have the measurements of a verified instance quote: %w", r.MeasurementErr)
	case r.BindErr != nil:
		return r.BindErr
	}
	return nil
}

// evalComposeManagerQuote checks the compose-manager quote of a NEAR model
// entry: Intel certificate chain and signature, debug off, every TD
// measurement equal to the verified instance quote, and REPORTDATA equal to
// sha256(canonical action log) || client nonce.
func evalComposeManagerQuote(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMQuote); f != nil {
		return f
	}
	if err := composeManagerQuoteErr(in.ComposeManager); err != nil {
		return factor(TierSupplyChain, FactorCMQuote, Fail, err.Error())
	}
	return factor(TierSupplyChain, FactorCMQuote, Pass, fmt.Sprintf(
		"compose-manager quote: Intel chain and signature valid, debug off, same measurements as the verified instance quote (MRTD, MRSEAM, MRSIGNERSEAM, MRCONFIGID, MROWNER, MROWNERCONFIG, RTMR0-3, TD_ATTRIBUTES, XFAM, TEE_TCB_SVN), REPORTDATA = sha256(%d actions) || client nonce",
		len(in.ComposeManager.Actions)))
}

// evalComposeManagerTCB checks the Intel PCS collateral and TCB status of
// the compose-manager quote.
func evalComposeManagerTCB(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMTCB); f != nil {
		return f
	}
	return evalTDXTCB(in.ComposeManager.Quote, TierSupplyChain, FactorCMTCB, true, "compose-manager quote")
}

// evalComposeManagerActions checks what the bound action log runs: every
// compose file it stages or brings up hashes to the file that GitHub serves
// at its commit under nearai/cvm-compose-files, and pins every service
// image by digest; every compose-manager it starts is
// nearaidev/compose-manager pinned by digest.
func evalComposeManagerActions(in *ReportInput) []FactorResult {
	if f := composeManagerPending(in, FactorCMActions); f != nil {
		return f
	}
	r := in.ComposeManager
	if err := composeManagerQuoteErr(r); err != nil {
		return factor(TierSupplyChain, FactorCMActions, Fail, "action log is not bound to a verified compose-manager quote: "+err.Error())
	}
	if r.SourceErr != nil {
		return factor(TierSupplyChain, FactorCMActions, Fail, r.SourceErr.Error())
	}
	return factor(TierSupplyChain, FactorCMActions, Pass, fmt.Sprintf(
		"%d actions bound by the compose-manager quote; %d compose files, each served by GitHub at its commit under %s (a fork's commit included) with its bytes and every service image pinned by digest (command, entrypoint, volumes, privileges and image repository not checked); last started %s",
		len(r.Actions), len(r.Deployments), ComposeFilesRepo, r.Running))
}
