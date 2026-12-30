package integration

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/defaults"
	"github.com/13rac1/teep/internal/provider/venice"
)

func TestIntegration_Venice_Fixture(t *testing.T) {
	ctx := context.Background()
	env := loadFixture(t, "venice_dstack")

	// Fetch historical v1 dstack attestation through replay using an explicit v1 route.
	attester, err := venice.NewAttester("https://api.venice.ai", "", []config.VeniceRoute{
		{Model: env.manifest.Model, Upstream: "Qwen/Qwen3.8-27B", Protocol: "v1", Format: attestation.FormatDstack},
	}, true)
	if err != nil {
		t.Fatal(err)
	}
	attester.SetClient(env.client)
	raw, err := attester.FetchAttestation(ctx, env.manifest.Model, env.nonce)
	if err != nil {
		t.Fatalf("fetch attestation: %v", err)
	}
	t.Logf("model=%s intel_quote=%d nvidia_payload=%d app_compose=%d",
		raw.Model, len(raw.IntelQuote), len(raw.NvidiaPayload), len(raw.AppCompose))

	// TDX
	tdxResult := attestation.VerifyTDXQuoteOnline(ctx, raw.IntelQuote, attestation.NewCollateralGetter(env.client), fixtureVerificationTime(&env))
	if tdxResult.ParseErr != nil {
		t.Fatalf("TDX parse: %v", tdxResult.ParseErr)
	}
	t.Logf("TDX: cert_chain=%v sig=%v collateral=%v fmspc=%s tcb=%s",
		tdxResult.CertChainErr, tdxResult.SignatureErr, tdxResult.CollateralErr,
		tdxResult.FMSPC, tdxResult.TcbStatus)

	// REPORTDATA binding
	detail, rdErr := venice.ReportDataVerifier{}.VerifyReportData(tdxResult.ReportData, raw, env.nonce)
	tdxResult.ReportDataBindingErr = rdErr
	tdxResult.ReportDataBindingDetail = detail
	t.Logf("REPORTDATA: detail=%q err=%v", detail, rdErr)

	// NVIDIA EAT
	var nvidiaResult *attestation.NvidiaVerifyResult
	if raw.NvidiaPayload != "" {
		nvidiaResult = attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, env.nonce)
		t.Logf("NVIDIA EAT: format=%s sig_err=%v claims_err=%v", nvidiaResult.Format, nvidiaResult.SignatureErr, nvidiaResult.ClaimsErr)
	}

	// NVIDIA NRAS (time-pinned for expired JWTs)
	var nrasResult *attestation.NvidiaVerifyResult
	if raw.NvidiaPayload != "" && raw.NvidiaPayload[0] == '{' {
		nrasResult = attestation.DefaultNVIDIAVerifier().VerifyNRAS(ctx, raw.NvidiaPayload, env.client,
			jwt.WithTimeFunc(func() time.Time { return env.manifest.CapturedAt }),
			jwt.WithLeeway(10*time.Second),
		)
		t.Logf("NRAS: format=%s sig_err=%v claims_err=%v result=%v",
			nrasResult.Format, nrasResult.SignatureErr, nrasResult.ClaimsErr, nrasResult.OverallResult)
	}

	// Compose binding
	var composeResult *attestation.ComposeBindingResult
	if raw.AppCompose != "" && tdxResult.ParseErr == nil {
		composeResult = &attestation.ComposeBindingResult{Checked: true}
		composeResult.Err = attestation.VerifyComposeBinding(raw.AppCompose, tdxResult.MRConfigID)
		t.Logf("compose binding: err=%v", composeResult.Err)
	}

	// Sigstore + Rekor
	modelCD := attestation.ExtractComposeDigests(raw.AppCompose)
	inventory := attestation.ComposeComponents(&modelCD, &attestation.ComposeDigests{}, venice.SupplyChainPolicy())
	if inventory.Err != nil || len(inventory.Batches) != 1 {
		t.Fatalf("expected one lookup group: %v", inventory.Err)
	}
	allDigests := inventory.Batches[0].Digests
	rc := attestation.NewRekorClient(env.client)
	sigstoreResults := rc.CheckSigstoreDigests(ctx, allDigests)
	t.Logf("sigstore: %d digests checked", len(sigstoreResults))
	var rekorResults []attestation.RekorProvenance
	for _, sr := range sigstoreResults {
		if sr.OK {
			prov := rc.FetchRekorProvenance(ctx, sr.Digest)
			t.Logf("  rekor: digest=%s hasCert=%v err=%v", prov.Digest[:min(16, len(prov.Digest))], prov.HasCert, prov.Err)
			rekorResults = append(rekorResults, prov)
		}
	}
	assertRekorExercised(t, sigstoreResults, rekorResults)

	// PoC
	poc := attestation.NewPoCClient(attestation.PoCPeers, attestation.PoCQuorum, env.client).
		WithVerificationTime(fixtureVerificationTime(&env))
	pocResult := poc.CheckQuote(ctx, raw.IntelQuote)
	t.Logf("PoC: registered=%v err=%v", pocResult.Registered, pocResult.Err)

	// Build report with provider defaults.
	modelPolicy, _ := defaults.MeasurementDefaults("venice")
	report := attestation.BuildReport(&attestation.ReportInput{
		Provider: "venice",
		Model:    env.manifest.Model,
		Raw:      raw,
		Nonce:    env.nonce,
		TDX:      tdxResult, ComposeManager: verifyComposeManager(t, &env, raw, tdxResult),
		Nvidia:            nvidiaResult,
		NvidiaNRAS:        nrasResult,
		PoC:               pocResult,
		Compose:           composeResult,
		Inventory:         inventory,
		Sigstore:          sigstoreResults,
		Rekor:             rekorResults,
		Policy:            modelPolicy,
		SupplyChainPolicy: venice.SupplyChainPolicy(),
		AllowFail:         serveAllowFail("venice", attestation.FormatDstack),
		Inapplicable:      attestation.DefaultInapplicableFactors(),
	})

	logReportFactors(t, report)

	assertVeniceReport(t, report)
}

func assertVeniceReport(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()

	assertMustPass(t, report, []string{
		"nonce_match",
		"tee_quote_present",
		"tee_quote_structure",
		"tee_debug_disabled",
		"tee_measurement",
		"signing_key_present",
		"tee_reportdata_binding",
		"nvidia_payload_present",
		"nvidia_nonce_client_bound",
		"e2ee_capable",
		"compose_binding",
		"event_log_integrity",
	})
	assertAllowedFail(t, report, []string{"sigstore_verification"}, "one image digest of the 2026-11-13 deployment is not in the Rekor log; the factor is allowed to fail by default for this provider")

	// Venice uses E2EE, not TLS binding.
	assertFactorStatus(t, report, "tls_key_binding", attestation.Skip)

	commonModelAssertions(t, report)

	if report.Passed < 10 {
		t.Errorf("expected at least 10 passing factors, got %d", report.Passed)
	}
	assertMissingLauncher(t, report)
}

func assertMissingActions(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()
	assertMustPass(t, report, []string{attestation.FactorCMQuote, attestation.FactorCMTCB})
	blocked := report.BlockedFactors()
	if len(blocked) != 1 || blocked[0].Name != attestation.FactorCMActions || blocked[0].Status != attestation.Fail {
		t.Errorf("expected only missing action sources to block")
	}
}
