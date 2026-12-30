package integration

import (
	"context"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/defaults"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

// extractBaseURL returns scheme+host from the first captured entry.
// This helper is for providers whose first entry is their evidence request.
func extractBaseURL(t *testing.T, entries []capture.RecordedEntry) string {
	t.Helper()
	if len(entries) == 0 {
		t.Fatal("no captured entries")
	}
	u, err := url.Parse(entries[0].URL)
	if err != nil {
		t.Fatalf("parse first entry URL: %v", err)
	}
	return u.Scheme + "://" + u.Host
}

func TestIntegration_NearDirect_Fixture(t *testing.T) {
	ctx := context.Background()
	env := loadFixture(t, "neardirect_near")

	// This test verifies signed evidence at its recorded route; replay tests validate selection metadata.
	baseURL := "https://" + env.manifest.NearRoute.Authority
	t.Logf("base URL: %s", baseURL)

	attester := neardirect.NewAttester(baseURL, "", true)
	attester.SetClientFactory(func() *http.Client { return &http.Client{Transport: env.client.Transport} })
	attester.SetMetadataClient(env.client)
	route, err := provider.NewResolvedRoute(baseURL, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := attester.FetchAttestationForRoute(ctx, route, env.manifest.Model, env.nonce)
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
	detail, rdErr := neardirect.ReportDataVerifier{}.VerifyReportData(tdxResult.ReportData, raw, env.nonce)
	tdxResult.ReportDataBindingErr = rdErr
	tdxResult.ReportDataBindingDetail = detail
	t.Logf("REPORTDATA: detail=%q err=%v", detail, rdErr)

	// NVIDIA EAT
	var nvidiaResult *attestation.NvidiaVerifyResult
	if raw.NvidiaPayload != "" {
		nvidiaResult = attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, env.nonce)
		t.Logf("NVIDIA EAT: format=%s sig_err=%v claims_err=%v", nvidiaResult.Format, nvidiaResult.SignatureErr, nvidiaResult.ClaimsErr)
	}

	// NVIDIA NRAS (time-pinned)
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
	inventory := attestation.ComposeComponents(&modelCD, &attestation.ComposeDigests{}, neardirect.SupplyChainPolicy())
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
	modelPolicy, _ := defaults.MeasurementDefaults("neardirect")
	composeManager := verifyComposeManager(t, &env, raw, tdxResult)
	report := attestation.BuildReport(&attestation.ReportInput{
		Provider:          "neardirect",
		Model:             env.manifest.Model,
		Raw:               raw,
		Nonce:             env.nonce,
		TDX:               tdxResult,
		Nvidia:            nvidiaResult,
		NvidiaNRAS:        nrasResult,
		PoC:               pocResult,
		Compose:           composeResult,
		ComposeManager:    composeManager,
		ImageRepos:        modelCD.Repos,
		Inventory:         inventory,
		Sigstore:          sigstoreResults,
		Rekor:             rekorResults,
		Policy:            modelPolicy,
		SupplyChainPolicy: neardirect.SupplyChainPolicy(),
		AllowFail:         serveAllowFail("neardirect", attestation.FormatDstack),
		E2EETest:          fixtureE2EEResult(env.manifest.E2EE),
		Inapplicable:      attestation.DefaultInapplicableFactors(),
	})

	logReportFactors(t, report)

	assertNeardirectReport(t, report)
	assertComposeManager(t, report)
}

func assertNeardirectReport(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()

	// NOTE: e2ee_capable is omitted because this fixture was captured with
	// signing_algo=ecdsa (128-char key). Re-capture with signing_algo=ed25519
	// to get a 64-char Ed25519 key and restore the e2ee_capable assertion.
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
		"tls_key_binding",
		"compose_binding",
		"event_log_integrity",
	})
	assertAllowedFail(t, report, []string{"sigstore_verification"}, "one image digest of the 2026-11-13 deployment is not in the Rekor log; the factor is allowed to fail by default for this provider")

	commonModelAssertions(t, report)

	if report.Passed < 10 {
		t.Errorf("expected at least 10 passing factors, got %d", report.Passed)
	}
	assertMissingLauncher(t, report)
}
