package attestpipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// VerifyTinfoilSupplyChain performs Tinfoil-specific Sigstore supply chain
// verification and code/hardware measurement comparison. Returns nil for
// non-Tinfoil formats.
func VerifyTinfoilSupplyChain(
	ctx context.Context,
	raw *attestation.RawAttestation,
	tdxResult *attestation.TDXVerifyResult,
	sevResult *attestation.SEVVerifyResult,
	prov *provider.Provider,
	modelName string,
	offline bool,
	client *http.Client,
	newVerifier func(*http.Client) *tinfoil.SigstoreVerifier,
) *attestation.TinfoilSupplyChainResult {
	if raw.BackendFormat != attestation.FormatTinfoil {
		return nil
	}
	// Prefer the repo discovered from the proxy endpoint (direct provider),
	// then the provider's static route supply-chain repo, then RepoForEvidence.
	sigstoreRepo := raw.TinfoilRepo
	if sigstoreRepo == "" && prov != nil {
		sigstoreRepo = prov.StaticRoute.SupplyChainRepo()
	}
	if sigstoreRepo == "" && prov != nil {
		sigstoreRepo = tinfoil.RepoForEvidence(prov.RouterEvidence, modelName)
	}
	if sigstoreRepo == "" {
		return &attestation.TinfoilSupplyChainResult{
			SigstoreErr: fmt.Errorf("no Tinfoil Sigstore repo for model %q", modelName),
		}
	}
	slog.DebugContext(ctx, "Tinfoil supply chain verification starting", "repo", sigstoreRepo)
	start := time.Now()
	result := &attestation.TinfoilSupplyChainResult{}

	bindingDetail := ""
	if tdxResult != nil {
		bindingDetail = tdxResult.ReportDataBindingDetail
	} else if sevResult != nil {
		bindingDetail = sevResult.ReportDataBindingDetail
	}
	result.GPUHashBound = strings.Contains(bindingDetail, "gpu_bound=true")
	result.NVSwitchHashBound = strings.Contains(bindingDetail, "nvswitch_bound=true")
	result.NVSwitchExpected = strings.Contains(bindingDetail, "nvswitch_bound=")

	if tdxResult != nil && tdxResult.ParseErr == nil {
		var mrSeamAllow map[string]struct{}
		if prov != nil {
			mrSeamAllow = prov.MeasurementPolicy.MRSeamAllow
		}
		pol := tinfoil.CheckTDXPolicy(tdxResult, mrSeamAllow)
		result.TDXPolicyErr = pol.Err()
		if result.TDXPolicyErr == nil {
			result.TDXPolicyDetail = "Tinfoil TDX policy: TD_ATTRIBUTES, XFAM, MR_SEAM, MR registers, RTMR3, TEE_TCB_SVN all pass"
		} else {
			result.TDXPolicyDetail = fmt.Sprintf("Tinfoil TDX policy checks failed: %v", result.TDXPolicyErr)
		}
	}

	if offline {
		slog.DebugContext(ctx, "Tinfoil supply chain: skipping Sigstore fetch (offline mode)")
		result.OfflineSkipped = true
		return result
	}

	if client == nil {
		client = config.NewAttestationClient(offline)
	}
	if newVerifier == nil {
		newVerifier = tinfoil.NewSigstoreVerifier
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

	if predicateType != tinfoil.PredicateMultiPlatform {
		result.CodeMatchErr = fmt.Errorf("unexpected predicate type %q, want %q", predicateType, tinfoil.PredicateMultiPlatform)
		return result
	}
	codeMeasurements, err := tinfoil.ParseMultiPlatformPredicate(predicateBytes)
	if err != nil {
		result.CodeMatchErr = fmt.Errorf("parse multi-platform predicate: %w", err)
		return result
	}

	switch {
	case tdxResult != nil && tdxResult.ParseErr == nil:
		compareTinfoilTDX(ctx, sv, codeMeasurements, tdxResult, result)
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

	slog.DebugContext(ctx, "Tinfoil supply chain verification complete", "elapsed", time.Since(start))
	return result
}

func compareTinfoilTDX(
	ctx context.Context,
	sv *tinfoil.SigstoreVerifier,
	codeMeasurements *tinfoil.CodeMeasurements,
	tdxResult *attestation.TDXVerifyResult,
	result *attestation.TinfoilSupplyChainResult,
) {
	enclave := tinfoil.EnclaveMeasurementsFromTDX(tdxResult)
	if err := tinfoil.CompareMultiPlatformTDX(codeMeasurements, enclave); err != nil {
		result.CodeMatchErr = err
	} else {
		result.CodeMatch = true
		result.CodeMatchDetail = fmt.Sprintf("TDX code measurements match Sigstore predicate (RTMR1=%s..., RTMR2=%s...)",
			truncTo(codeMeasurements.RTMR1, 16), truncTo(codeMeasurements.RTMR2, 16))
	}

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
}

func truncTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
