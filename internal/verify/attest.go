package verify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/trustedrouter"
)

// fetchAttestation fetches raw attestation data from the provider with timing log.
func fetchAttestation(ctx context.Context, attester provider.Attester, providerName, modelName string, nonce attestation.Nonce) (*attestation.RawAttestation, error) {
	slog.Debug("attestation fetch starting", "provider", providerName, "model", modelName)
	fetchStart := time.Now()
	raw, err := attester.FetchAttestation(ctx, modelName, nonce)
	if err != nil {
		return nil, fmt.Errorf("fetch attestation from %s model %s: %w", providerName, modelName, err)
	}
	slog.Debug("attestation fetch complete", "provider", providerName, "elapsed", time.Since(fetchStart))
	return raw, nil
}

// verifyTDX runs TDX quote verification and report data binding.
// Returns nil if no intel_quote is present.
func verifyTDX(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, providerName string, verifier attestation.TDXVerifier) *attestation.TDXVerifyResult {
	if raw.IntelQuote == "" {
		return nil
	}
	slog.Debug("TDX verification starting", "quote_len", len(raw.IntelQuote))
	tdxStart := time.Now()
	tdxResult := verifier(ctx, raw.IntelQuote)
	if rdVerifier := newReportDataVerifier(providerName); rdVerifier != nil && tdxResult.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(tdxResult.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.Debug("no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			tdxResult.ReportDataBindingErr = err
			tdxResult.ReportDataBindingDetail = detail
		}
	}
	slog.Debug("TDX verification complete", "elapsed", time.Since(tdxStart))
	return tdxResult
}

// verifySEV runs SEV-SNP report verification and report data binding.
// Returns nil if no SEV report is present.
func verifySEV(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, providerName string, verifier attestation.SEVVerifier) *attestation.SEVVerifyResult {
	if len(raw.SEVReportBytes) == 0 {
		return nil
	}
	slog.Debug("SEV-SNP verification starting", "report_len", len(raw.SEVReportBytes))
	sevStart := time.Now()
	sevResult := verifier(ctx, raw.SEVReportBytes)
	if rdVerifier := newReportDataVerifier(providerName); rdVerifier != nil && sevResult.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(sevResult.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.Debug("no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			sevResult.ReportDataBindingErr = err
			sevResult.ReportDataBindingDetail = detail
		}
	}
	slog.Debug("SEV-SNP verification complete", "elapsed", time.Since(sevStart))
	return sevResult
}

// verifyGatewaySEV verifies a SEV-SNP gateway report for providers that attest
// an intermediary rather than the model endpoint (tinfoil_v3_cloud). The
// REPORTDATA verifier is the provider's own, because the gateway report binds
// the provider's own crypto material.
func verifyGatewaySEV(ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce, providerName string, verifier attestation.SEVVerifier) *attestation.SEVVerifyResult {
	if len(raw.GatewaySEVReportBytes) == 0 {
		return nil
	}
	slog.Debug("gateway SEV-SNP verification starting", "report_len", len(raw.GatewaySEVReportBytes))
	result := verifier(ctx, raw.GatewaySEVReportBytes)
	if rdVerifier := newReportDataVerifier(providerName); rdVerifier != nil && result.ParseErr == nil {
		detail, err := rdVerifier.VerifyReportData(result.ReportData, raw, nonce)
		if errors.Is(err, multi.ErrNoVerifier) {
			slog.Debug("no REPORTDATA verifier for backend format", "format", raw.BackendFormat)
		} else {
			result.ReportDataBindingErr = err
			result.ReportDataBindingDetail = detail
		}
	}
	slog.Debug("gateway SEV-SNP verification complete")
	return result
}

// verifyNVIDIA runs NVIDIA EAT and NRAS verification.
// Returns nil for either if not applicable.
func verifyNVIDIA(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	client *http.Client,
	offline bool,
	nv *attestation.NVIDIAVerifier,
	nrasJWTOpts ...jwt.ParserOption,
) (eat, nras *attestation.NvidiaVerifyResult) {
	if raw.NvidiaPayload != "" {
		slog.DebugContext(ctx, "NVIDIA verification starting", "payload_len", len(raw.NvidiaPayload))
		nvidiaStart := time.Now()
		eat = attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, nonce)
		slog.DebugContext(ctx, "NVIDIA verification complete", "elapsed", time.Since(nvidiaStart))
	} else if len(raw.GPUEvidence) > 0 {
		requesterNonce, err := chutes.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			eat = &attestation.NvidiaVerifyResult{SignatureErr: fmt.Errorf("GPU requester nonce: %w", err)}
			return eat, nil
		}
		slog.DebugContext(ctx, "NVIDIA GPU direct verification starting", "gpus", len(raw.GPUEvidence))
		nvidiaStart := time.Now()
		eat = attestation.VerifyNVIDIAGPUDirect(ctx, raw.GPUEvidence, nonce, requesterNonce)
		slog.DebugContext(ctx, "NVIDIA GPU direct verification complete", "elapsed", time.Since(nvidiaStart))
	}
	if !offline && raw.NvidiaPayload != "" && raw.NvidiaPayload[0] == '{' {
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting")
		nrasStart := time.Now()
		nras = nv.VerifyNRAS(ctx, raw.NvidiaPayload, client, nrasJWTOpts...)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete", "elapsed", time.Since(nrasStart))
	} else if !offline && len(raw.GPUEvidence) > 0 {
		requesterNonce, err := chutes.GPURequesterNonce(nonce, raw.SigningKey)
		if err != nil {
			return eat, &attestation.NvidiaVerifyResult{SignatureErr: fmt.Errorf("GPU requester nonce: %w", err)}
		}
		eatJSON := attestation.GPUEvidenceToEAT(raw.GPUEvidence, requesterNonce.Hex())
		slog.DebugContext(ctx, "NVIDIA NRAS verification starting (synthesized EAT)")
		nrasStart := time.Now()
		nras = nv.VerifyNRAS(ctx, eatJSON, client, nrasJWTOpts...)
		slog.DebugContext(ctx, "NVIDIA NRAS verification complete (synthesized EAT)", "elapsed", time.Since(nrasStart))
	}
	return eat, nras
}

func nrasJWTParserOptions(verificationTime time.Time) []jwt.ParserOption {
	if verificationTime.IsZero() {
		return nil
	}
	return []jwt.ParserOption{
		jwt.WithTimeFunc(func() time.Time { return verificationTime }),
		jwt.WithLeeway(10 * time.Second),
	}
}

// checkPoC runs a Proof of Cloud check for the given intel_quote.
// Returns nil if offline or quote is empty.
func checkPoC(ctx context.Context, quote string, client *http.Client, offline bool, verificationTime time.Time) *attestation.PoCResult {
	if offline || quote == "" {
		return nil
	}
	slog.Debug("Proof of Cloud check starting")
	pocStart := time.Now()
	poc := attestation.NewPoCClient(attestation.PoCPeers, attestation.PoCQuorum, client).
		WithVerificationTime(verificationTime)
	result := poc.CheckQuote(ctx, quote)
	slog.Debug("Proof of Cloud check complete", "elapsed", time.Since(pocStart),
		"registered", result != nil && result.Registered)
	return result
}

// verifyGatewayTDX verifies gateway TDX, compose binding, and PoC for
// providers that populate GatewayIntelQuote (nearcloud, venice ACI/1). The
// REPORTDATA binding scheme is per-provider (rdVerifier, selected by
// newGatewayReportDataVerifier); with a nil verifier the binding detail
// stays empty and evalGatewayReportDataBinding fails closed.
//
// SYNC: proxy.verifyGatewayTDX does the same for teep serve.
func verifyGatewayTDX(
	ctx context.Context, raw *attestation.RawAttestation, nonce attestation.Nonce,
	client *http.Client, offline bool, verifier attestation.TDXVerifier,
	rdVerifier provider.ReportDataVerifier, verificationTime time.Time,
) (tdx *attestation.TDXVerifyResult, compose *attestation.ComposeBindingResult, poc *attestation.PoCResult) {
	if raw.GatewayIntelQuote == "" {
		return nil, nil, nil
	}
	slog.Debug("gateway TDX verification starting", "quote_len", len(raw.GatewayIntelQuote))
	tdx = verifier(ctx, raw.GatewayIntelQuote)
	if tdx.ParseErr == nil && rdVerifier != nil {
		detail, rdErr := rdVerifier.VerifyReportData(tdx.ReportData, raw, nonce)
		tdx.ReportDataBindingErr = rdErr
		tdx.ReportDataBindingDetail = detail
	}
	if raw.GatewayAppCompose != "" && tdx.ParseErr == nil {
		compose = &attestation.ComposeBindingResult{Checked: true}
		compose.Err = attestation.VerifyComposeBinding(raw.GatewayAppCompose, tdx.MRConfigID)
	}
	poc = checkPoC(ctx, raw.GatewayIntelQuote, client, offline, verificationTime)
	slog.Debug("gateway TDX verification complete")
	return tdx, compose, poc
}

// verifyGatewayGCPCS verifies a Google Cloud Confidential Space OIDC JWT for
// providers that attest a Confidential Space gateway (trustedrouter).
//
// SYNC: proxy.verifyGatewayGCPCS does the same for teep serve.
func verifyGatewayGCPCS(
	ctx context.Context,
	raw *attestation.RawAttestation,
	nonce attestation.Nonce,
	client *http.Client,
	offline bool,
	verifier *attestation.GCPCSVerifier,
	releaseURL string,
	gwPolicy attestation.MeasurementPolicy,
	verificationTime time.Time,
) *attestation.GCPCSVerifyResult {
	if raw.GatewayCSJWT == "" {
		return nil
	}
	if verifier == nil {
		verifier = attestation.DefaultGCPCSVerifier()
	}
	policy := trustedrouter.BuildPolicy(ctx, client, releaseURL, gwPolicy, offline)
	slog.DebugContext(ctx, "gateway Confidential Space verification starting", "jwt_len", len(raw.GatewayCSJWT))
	res := verifier.Verify(ctx, raw.GatewayCSJWT, nonce, raw.GatewayCSCertSHA256, policy, offline, client, verificationTime)
	slog.DebugContext(ctx, "gateway Confidential Space verification complete", "online_verified", res.OnlineVerified)
	return res
}

// checkSigstore checks sigstore digests and fetches Rekor provenance for
// matches. Tolerates a nil scPolicy: the policy here only selects which
// Rekor entry is preferred per digest; policy-vs-data validation happens in
// the report dispatchers, which fail closed on a nil policy (SEE:
// attestation.NoSupplyChainSurface).
func checkSigstore(
	ctx context.Context,
	digests []string,
	digestToRepo map[string]string,
	scPolicy *attestation.SupplyChainPolicy,
	client *http.Client,
	offline bool,
	memo *attestation.SupplyChainMemo,
) ([]attestation.SigstoreResult, []attestation.RekorProvenance) {
	if len(digests) == 0 || offline {
		return nil, nil
	}
	rc := attestation.NewRekorClient(client)
	sigstoreResults := memo.CheckSigstoreDigests(ctx, rc, digests)
	for _, r := range sigstoreResults {
		switch {
		case r.OK:
			slog.Info("Sigstore check passed", "digest", "sha256:"+r.Digest[:min(16, len(r.Digest))]+"...", "status", r.Status)
		case r.Err != nil:
			slog.Warn("Sigstore check failed", "digest", "sha256:"+r.Digest[:min(16, len(r.Digest))]+"...", "err", r.Err)
		default:
			slog.Warn("Sigstore check failed", "digest", "sha256:"+r.Digest[:min(16, len(r.Digest))]+"...", "status", r.Status)
		}
	}
	var okDigests []string
	for _, sr := range sigstoreResults {
		if sr.OK {
			slog.Info("fetching Rekor provenance", "digest", "sha256:"+sr.Digest[:min(16, len(sr.Digest))]+"...")
			okDigests = append(okDigests, sr.Digest)
		}
	}
	if len(okDigests) == 0 {
		return sigstoreResults, nil
	}
	rekorResults := memo.FetchRekorProvenancesForPolicy(ctx, rc, okDigests, digestToRepo, scPolicy)
	for i := range rekorResults {
		prov := &rekorResults[i]
		d := okDigests[i]
		switch {
		case prov.Err != nil:
			slog.Warn("Rekor provenance fetch failed", "digest", "sha256:"+d[:min(16, len(d))]+"...", "err", prov.Err)
		case prov.HasCert:
			slog.Info("Rekor provenance found",
				"digest", "sha256:"+d[:min(16, len(d))]+"...",
				"issuer", prov.OIDCIssuer,
				"repo", prov.SourceRepo,
				"commit", prov.SourceCommit[:min(7, len(prov.SourceCommit))],
				"runner", prov.RunnerEnv,
			)
		default:
			slog.Info("Rekor entry has raw public key (no Fulcio provenance)", "digest", "sha256:"+d[:min(16, len(d))]+"...")
		}
	}
	return sigstoreResults, rekorResults
}

// verifyTinfoilSupplyChain performs Tinfoil-specific Sigstore supply chain
// verification and code/hardware measurement comparison. Returns nil for
// non-Tinfoil providers.
//
// providerName determines which Sigstore repo to verify against:
// tinfoil_v3_cloud attests the router enclave (confidential-model-router),
// while tinfoil_v3_direct attests per-model inference enclaves.
//
// newVerifier selects the source of the Sigstore trusted root: TUF for a live
// verification, the embedded root for a replay (SEE: sigstoreVerifierFor).
func verifyTinfoilSupplyChain(
	ctx context.Context,
	raw *attestation.RawAttestation,
	tdxResult *attestation.TDXVerifyResult,
	sevResult *attestation.SEVVerifyResult,
	providerName, modelName string,
	policy attestation.MeasurementPolicy,
	offline bool,
	client *http.Client,
	newVerifier func(*http.Client) *tinfoil.SigstoreVerifier,
) *attestation.TinfoilSupplyChainResult {
	if raw.BackendFormat != attestation.FormatTinfoil {
		return nil
	}
	// Use the repo from the proxy discovery endpoint if available (direct
	// provider), otherwise fall back to RepoForProvider. The proxy endpoint
	// returns the correct repo name which may differ from the convention
	// (e.g. "glm-5-2" → "tinfoilsh/confidential-glm5-2" not "confidential-glm-5-2").
	sigstoreRepo := raw.TinfoilRepo
	if sigstoreRepo == "" {
		sigstoreRepo = tinfoil.RepoForProvider(providerName, modelName)
	}
	if sigstoreRepo == "" {
		return &attestation.TinfoilSupplyChainResult{
			SigstoreErr: fmt.Errorf("no Tinfoil Sigstore repo for provider %q model %q", providerName, modelName),
		}
	}
	slog.Debug("Tinfoil supply chain verification starting", "repo", sigstoreRepo)
	start := time.Now()
	result := &attestation.TinfoilSupplyChainResult{}

	// Check GPU hash bound from REPORTDATA verification detail.
	bindingDetail := ""
	if tdxResult != nil {
		bindingDetail = tdxResult.ReportDataBindingDetail
	} else if sevResult != nil {
		bindingDetail = sevResult.ReportDataBindingDetail
	}
	result.GPUHashBound = strings.Contains(bindingDetail, "gpu_bound=true")
	result.NVSwitchHashBound = strings.Contains(bindingDetail, "nvswitch_bound=true")
	result.NVSwitchExpected = strings.Contains(bindingDetail, "nvswitch_bound=")

	// TDX policy checks.
	if tdxResult != nil && tdxResult.ParseErr == nil {
		pol := tinfoil.CheckTDXPolicy(tdxResult, policy.MRSeamAllow)
		result.TDXPolicyErr = pol.Err()
		if result.TDXPolicyErr == nil {
			result.TDXPolicyDetail = "Tinfoil TDX policy: TD_ATTRIBUTES, XFAM, MR_SEAM, MR registers, RTMR3, TEE_TCB_SVN all pass"
		} else {
			result.TDXPolicyDetail = fmt.Sprintf("Tinfoil TDX policy checks failed: %v", result.TDXPolicyErr)
		}
	}

	if offline {
		slog.Debug("Tinfoil supply chain: skipping Sigstore fetch (offline mode)")
		return result
	}

	// Sigstore DSSE bundle verification.
	if client == nil {
		client = config.NewAttestationClient(offline)
	}
	sv := newVerifier(client)
	predicateBytes, predicateType, signer, err := sv.FetchAndVerify(ctx, sigstoreRepo)
	if err != nil {
		result.SigstoreErr = err
		result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: sigstoreRepo, SigstoreErr: err})
		slog.WarnContext(ctx, "Tinfoil Sigstore verification failed",
			"repo", sigstoreRepo, "err", err)
		return result
	}
	result.SigstoreVerified = true
	result.Components = append(result.Components, attestation.TinfoilComponentResult{
		Repo: sigstoreRepo, SigstoreVerified: true,
		OIDCIssuer: signer.OIDCIssuer, SAN: signer.SAN,
	})
	result.SigstoreDetail = fmt.Sprintf("Sigstore DSSE verified for %s (predicate: %s)", sigstoreRepo, predicateType)

	// Parse code measurements from the verified predicate.
	if predicateType != tinfoil.PredicateMultiPlatform {
		result.CodeMatchErr = fmt.Errorf("unexpected predicate type %q, want %q", predicateType, tinfoil.PredicateMultiPlatform)
		return result
	}
	codeMeasurements, err := tinfoil.ParseMultiPlatformPredicate(predicateBytes)
	if err != nil {
		result.CodeMatchErr = fmt.Errorf("parse multi-platform predicate: %w", err)
		return result
	}

	// Build enclave measurements and compare.
	switch {
	case tdxResult != nil && tdxResult.ParseErr == nil:
		enclave := tinfoil.EnclaveMeasurementsFromTDX(tdxResult)
		if err := tinfoil.CompareMultiPlatformTDX(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("TDX code measurements match Sigstore predicate (RTMR1=%s..., RTMR2=%s...)",
				truncTo(codeMeasurements.RTMR1, 16), truncTo(codeMeasurements.RTMR2, 16))
		}

		// Hardware measurement match (TDX only).
		hwPredBytes, hwPredType, hwSigner, hwErr := sv.FetchAndVerify(ctx, tinfoil.HardwareMeasurementsRepo)
		switch {
		case hwErr != nil:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: hwErr})
			result.HWMatchErr = fmt.Errorf("fetch hardware measurements: %w", hwErr)
		case hwPredType != tinfoil.PredicateHardwareMeasurements:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{Repo: tinfoil.HardwareMeasurementsRepo, SigstoreErr: fmt.Errorf("unexpected hardware predicate type %q", hwPredType)})
			result.HWMatchErr = fmt.Errorf("unexpected hardware predicate type %q", hwPredType)
		default:
			result.Components = append(result.Components, attestation.TinfoilComponentResult{
				Repo: tinfoil.HardwareMeasurementsRepo, SigstoreVerified: true,
				OIDCIssuer: hwSigner.OIDCIssuer, SAN: hwSigner.SAN,
			})
			entries, parseErr := tinfoil.ParseHardwareMeasurements(hwPredBytes)
			if parseErr != nil {
				result.HWMatchErr = fmt.Errorf("parse hardware measurements: %w", parseErr)
			} else if matchID, matchErr := tinfoil.MatchHardwareMeasurements(entries, enclave); matchErr != nil {
				result.HWMatchErr = matchErr
			} else {
				result.HWMatch = matchID
			}
		}

	case sevResult != nil && sevResult.ParseErr == nil:
		enclave := tinfoil.EnclaveMeasurementsFromSEV(sevResult)
		if err := tinfoil.CompareMultiPlatformSEVSNP(codeMeasurements, enclave); err != nil {
			result.CodeMatchErr = err
		} else {
			result.CodeMatch = true
			result.CodeMatchDetail = fmt.Sprintf("SEV-SNP code measurement matches Sigstore predicate (%s...)",
				truncTo(codeMeasurements.SNPMeasurement, 16))
		}

	default:
		result.CodeMatchErr = errors.New("no parseable TDX or SEV-SNP result for code measurement comparison")
	}

	slog.Debug("Tinfoil supply chain verification complete", "elapsed", time.Since(start))
	return result
}

// sigstoreVerifierFor returns the constructor of the Sigstore verifier of a
// run. Only a replay uses the embedded trusted root.
func sigstoreVerifierFor(opts *Options) func(*http.Client) *tinfoil.SigstoreVerifier {
	if opts.replay {
		return tinfoil.NewReplaySigstoreVerifier
	}
	return tinfoil.NewSigstoreVerifier
}

// truncTo returns the first n characters of s, or s itself if shorter.
func truncTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
