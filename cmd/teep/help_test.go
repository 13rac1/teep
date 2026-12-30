package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
)

func TestGatewayTCBHelp(t *testing.T) {
	for _, tc := range []struct{ name, check string }{
		{attestation.FactorGWTCBCurrent, "UpToDate"},
		{attestation.FactorGWTCBNotRevoked, "PCK"},
	} {
		f, ok := findFactorByName(tc.name)
		for _, term := range []string{"Intel PCS", tc.check, "SEV-SNP", "offline"} {
			if !ok || !strings.Contains(f.Description, term) {
				t.Errorf("%s omits %s", tc.name, term)
			}
		}
	}
}

// Every allowlistable factor must be documented, in report order. The registry
// may hold more: a factor kept out of KnownFactors so no allow_fail list can
// reach it still blocks requests, so an operator must be able to look it up.
func TestFactorRegistryMatchesKnownFactors(t *testing.T) {
	documented := make(map[string]bool, len(factorRegistry))
	var known []string
	for _, f := range factorRegistry {
		documented[f.Name] = true
		if slices.Contains(attestation.KnownFactors, f.Name) {
			known = append(known, f.Name)
		}
	}
	for _, name := range attestation.KnownFactors {
		if !documented[name] {
			t.Errorf("KnownFactors has %q with no factorRegistry entry; teep help factors cannot explain it", name)
		}
	}
	for i, name := range known {
		if i < len(attestation.KnownFactors) && name != attestation.KnownFactors[i] {
			t.Errorf("factor[%d]: registry=%q, KnownFactors=%q", i, name, attestation.KnownFactors[i])
		}
	}
}

// The factor that no allow_fail list can reach is the one an operator is most
// likely to look up, because nothing in config explains it.
func TestFactorRegistryDocumentsEvidenceVerified(t *testing.T) {
	if _, ok := findFactorByName(attestation.FactorEvidenceVerified); !ok {
		t.Errorf("teep help factors cannot explain %q, which blocks requests and cannot be allow_fail'd",
			attestation.FactorEvidenceVerified)
	}
}

func TestFactorRegistryTiers(t *testing.T) {
	tierNumbers := make(map[int]bool)
	for _, tier := range tierRegistry {
		tierNumbers[tier.Number] = true
	}
	for i, f := range factorRegistry {
		if !tierNumbers[f.Tier] {
			t.Errorf("factor[%d] %q: tier=%d is not in tierRegistry", i, f.Name, f.Tier)
		}
	}
}

func TestFactorRegistryNamesMatchReport(t *testing.T) {
	// Base report (no gateway) should match the first 24 factors.
	nonce := attestation.NewNonce()
	raw := &attestation.RawAttestation{
		Nonce:      nonce.Hex(),
		Model:      "test",
		IntelQuote: "dGVzdA==",
		SigningKey: "04" + strings.Repeat("ab", 64), // dummy uncompressed key
	}
	report := attestation.BuildReport(&attestation.ReportInput{Provider: "test", Model: "test", Raw: raw, Nonce: nonce})

	// Base factors are the first 24 in both factorRegistry and KnownFactors.
	baseFactorCount := len(report.Factors)
	for i, rf := range report.Factors {
		if i >= len(factorRegistry) {
			t.Errorf("report factor[%d] %q has no registry entry", i, rf.Name)
			continue
		}
		if factorRegistry[i].Name != rf.Name {
			t.Errorf("factor[%d]: registry=%q, report=%q", i, factorRegistry[i].Name, rf.Name)
		}
	}
	t.Logf("base report has %d factors", baseFactorCount)
}

func TestFactorRegistryDescriptions(t *testing.T) {
	allFactors := append(slices.Clone(attestation.KnownFactors), attestation.FactorEvidenceVerified)
	for _, name := range allFactors {
		if _, ok := findFactorByName(name); !ok {
			t.Errorf("factorRegistry is missing %q", name)
		}
	}
	invertedPrefixes := []string{"No ", "Cannot "}
	invertedSubstrings := []string{"does not ", "did not "}
	for i, f := range factorRegistry {
		if f.Summary == "" {
			t.Errorf("factor[%d] %q: Summary is empty", i, f.Name)
		}
		for _, prefix := range invertedPrefixes {
			if strings.HasPrefix(f.Summary, prefix) {
				t.Errorf("factor[%d] %q: Summary %q uses inverted failure phrasing", i, f.Name, f.Summary)
			}
		}
		for _, sub := range invertedSubstrings {
			if strings.Contains(f.Summary, sub) {
				t.Errorf("factor[%d] %q: Summary %q uses inverted failure phrasing", i, f.Name, f.Summary)
			}
		}
		if f.Description == "" {
			t.Errorf("factor[%d] %q: Description is empty", i, f.Name)
		}
	}
}

func TestTierRegistryHasEntries(t *testing.T) {
	if len(tierRegistry) == 0 {
		t.Error("tier registry is empty")
	}
	for i, tier := range tierRegistry {
		if tier.Number != i+1 {
			t.Errorf("tier[%d]: Number=%d, want %d", i, tier.Number, i+1)
		}
		if tier.Label == "" {
			t.Errorf("tier[%d]: Label is empty", i)
		}
	}
}

func TestFindFactorByName(t *testing.T) {
	f, ok := findFactorByName("tls_key_binding")
	if !ok {
		t.Fatal("tls_key_binding not found")
	}
	if f.Tier != 3 {
		t.Errorf("tls_key_binding tier: got %d, want 3", f.Tier)
	}

	_, ok = findFactorByName("nonexistent_factor")
	if ok {
		t.Error("nonexistent_factor should not be found")
	}
}

func TestWrapText(t *testing.T) {
	text := "This is a moderately long string that should be wrapped at a reasonable width for terminal display purposes."
	wrapped := wrapText(text, 4, 40)
	for i, line := range strings.Split(wrapped, "\n") {
		if len(line) > 40 {
			t.Errorf("line %d exceeds 40 chars (%d): %q", i, len(line), line)
		}
		if i > 0 && !strings.HasPrefix(line, "    ") {
			t.Errorf("line %d missing 4-space indent: %q", i, line)
		}
	}
}

func TestWrapTextEmpty(t *testing.T) {
	if got := wrapText("", 0, 80); got != "" {
		t.Errorf("wrapText empty: got %q, want empty", got)
	}
}

func TestWrapTextSingleWord(t *testing.T) {
	got := wrapText("hello", 2, 80)
	if got != "  hello" {
		t.Errorf("wrapText single word: got %q, want %q", got, "  hello")
	}
}

// --------------------------------------------------------------------------
// Help printer tests — capture stdout via os.Pipe
// --------------------------------------------------------------------------

// captureStdout runs fn while capturing stdout. Returns the captured output.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w

	fn()

	w.Close()
	os.Stdout = origStdout

	buf := make([]byte, 64*1024)
	n, _ := r.Read(buf)
	r.Close()
	return string(buf[:n])
}

func TestPrintOverview(t *testing.T) {
	out := captureStdout(t, printOverview)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"teep", "Usage:", "serve", "verify", "help", "measurements"} {
		if !strings.Contains(out, want) {
			t.Errorf("printOverview missing %q", want)
		}
	}
}

func TestPrintServeHelp(t *testing.T) {
	out := captureStdout(t, printServeHelp)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"teep serve", "provider:model", "--offline"} {
		if !strings.Contains(out, want) {
			t.Errorf("printServeHelp missing %q", want)
		}
	}
}

func TestPrintVerifyHelp(t *testing.T) {
	out := captureStdout(t, printVerifyHelp)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"teep verify", "PROVIDER", "--model", "--update-config", "--config-out"} {
		if !strings.Contains(out, want) {
			t.Errorf("printVerifyHelp missing %q", want)
		}
	}
}

func TestPrintTiersHelp(t *testing.T) {
	out := captureStdout(t, printTiersHelp)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"Verification Tiers", "Tier 1", "Tier 2", "Tier 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("printTiersHelp missing %q", want)
		}
	}
}

func TestPrintFactorsHelp(t *testing.T) {
	out := captureStdout(t, printFactorsHelp)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"Verification Factors", "nonce_match", "tee_quote_present"} {
		if !strings.Contains(out, want) {
			t.Errorf("printFactorsHelp missing %q", want)
		}
	}
}

func TestPrintFactorHelp(t *testing.T) {
	f, ok := findFactorByName("tls_key_binding")
	if !ok {
		t.Fatal("tls_key_binding not found")
	}

	out := captureStdout(t, func() { printFactorHelp(f) })
	t.Logf("output length: %d", len(out))

	for _, want := range []string{"tls_key_binding", "Tier 3"} {
		if !strings.Contains(out, want) {
			t.Errorf("printFactorHelp missing %q", want)
		}
	}
}

func TestRunHelp_NoArgs(t *testing.T) {
	out := captureStdout(t, func() { runHelp(nil) })
	if !strings.HasPrefix(out, "TEE Proof (teep) — ") {
		first, _, _ := strings.Cut(out, "\n")
		t.Errorf("runHelp(nil) overview starts with %q, want the TEE Proof (teep) header", first)
	}
}

func TestRunHelp_Serve(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"serve"}) })
	if !strings.Contains(out, "teep serve") {
		t.Error("runHelp(serve) should print serve help")
	}
}

func TestRunHelp_Verify(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"verify"}) })
	if !strings.Contains(out, "teep verify") {
		t.Error("runHelp(verify) should print verify help")
	}
}

func TestRunHelp_Tiers(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"tiers"}) })
	if !strings.Contains(out, "Verification Tiers") {
		t.Error("runHelp(tiers) should print tiers help")
	}
}

func TestRunHelp_Factors(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"factors"}) })
	if !strings.Contains(out, "Verification Factors") {
		t.Error("runHelp(factors) should print factors help")
	}
}

func TestRunHelp_FactorName(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"nonce_match"}) })
	if !strings.Contains(out, "nonce_match") {
		t.Error("runHelp(nonce_match) should print factor help")
	}
}

func TestPrintMeasurementsHelp(t *testing.T) {
	out := captureStdout(t, printMeasurementsHelp)
	t.Logf("output length: %d", len(out))

	for _, want := range []string{
		"TDX Measurement Allowlists",
		"MRSEAM", "MRTD", "RTMR0", "RTMR1", "RTMR2", "RTMR3",
		"--update-config",
		"dstack-mr measure",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("printMeasurementsHelp missing %q", want)
		}
	}
}

func TestRunHelp_Measurements(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"measurements"}) })
	if !strings.Contains(out, "TDX Measurement Allowlists") {
		t.Error("runHelp(measurements) should print measurements help")
	}
}

func TestRunHelp_UnknownTopic(t *testing.T) {
	// Unknown topic prints error to stderr and overview to stdout.
	out := captureStdout(t, func() { runHelp([]string{"nonexistent"}) })
	// Overview should still be printed.
	if !strings.Contains(out, "teep") {
		t.Error("runHelp(nonexistent) should print overview as fallback")
	}
}

func TestRunHelp_SelfCheck(t *testing.T) {
	out := captureStdout(t, func() { runHelp([]string{"self-check"}) })
	t.Logf("runHelp(self-check) output length: %d", len(out))
	if !strings.Contains(out, "self-check") {
		t.Error("runHelp(self-check) should print self-check help")
	}
}

func TestComposeProvenanceHelp(t *testing.T) {
	for _, name := range []string{attestation.FactorBuildTransparency, attestation.FactorSigstoreVerify} {
		f, ok := findFactorByName(name)
		if !ok || !strings.Contains(f.Description, "publisher signature") || !strings.Contains(f.Description, "Rekor") || strings.Contains(f.Description, "prove the components") {
			t.Errorf("%s must describe the limits of Rekor evidence", name)
		}
	}
}

func TestCoreTCBHelp(t *testing.T) {
	f, ok := findFactorByName(attestation.FactorTEETCBCurrent)
	for _, term := range []string{"only UpToDate", "SWHardeningNeeded fails", "SEV-SNP"} {
		if !ok || !strings.Contains(f.Description, term) {
			t.Errorf("core TCB help omits %s", term)
		}
	}
}

// Keep README.md and README_ADVANCED.md aligned with cmd/teep/help.go as the
// single canonical per-factor reference (`teep help factors`).
func TestSharedFactorReference(t *testing.T) {
	for _, path := range []string{"../../README.md", "../../README_ADVANCED.md"} {
		doc, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		text := string(doc)
		if !strings.Contains(text, "teep help factors") {
			t.Errorf("%s does not direct readers to `teep help factors`", path)
		}
		for _, tier := range tierRegistry {
			if !strings.Contains(text, tier.Label) {
				t.Errorf("%s omits tier label %q", path, tier.Label)
			}
		}
	}
}

func TestCPUGPUChainHelp(t *testing.T) {
	f, ok := findFactorByName(attestation.FactorCPUGPUChain)
	if !ok {
		t.Fatal("missing CPU and GPU binding help")
	}
	for _, term := range []string{
		"Tinfoil", "GPU evidence hash", "CPU REPORTDATA", "rejects all device evidence items",
		"no supported route passes", attestation.FactorTEEReportData, attestation.FactorNvidiaClientNonce,
		"proves neither a joint request nor that the CPU and GPU are on the same machine",
	} {
		if !strings.Contains(f.Description, term) {
			t.Errorf("CPU and GPU binding help omits %q", term)
		}
	}
	for _, term := range []string{"factors 1, 8, 14", "requested together", "RTMR"} {
		if strings.Contains(f.Description, term) {
			t.Errorf("CPU and GPU binding help retains %q", term)
		}
	}
}

func TestSharedGatewayHelp(t *testing.T) {
	for name, terms := range map[string][]string{
		attestation.FactorCMQuote:      {"Venice dstack", "NEAR", "nonce"},
		attestation.FactorCMTCB:        {"Venice dstack", "NEAR", "UpToDate"},
		attestation.FactorCMActions:    {"Venice v1 dstack enforces", "NearDirect, NearCloud and Venice sealed chat allow", "fork"},
		attestation.FactorGWReportData: {"NEAR Cloud", "Venice sealed chat binds the gateway Ed25519 address", "Venice and NanoGPT ACI", "secp256k1", "Phala Cloud", "keyset digest", "Tinfoil Cloud", "HPKE"},
		attestation.FactorNonceMatch:   {"Venice ACI enforces", "NanoGPT ACI and Phala Cloud allow"},
		attestation.FactorGWNonceMatch: {"NEAR Cloud and Venice sealed chat check separate model and gateway echoes of one client nonce", "Venice ACI enforces", "NanoGPT ACI and Phala Cloud allow"},
	} {
		f, ok := findFactorByName(name)
		for _, term := range terms {
			if !ok || !strings.Contains(f.Description, term) {
				t.Errorf("%s omits %s", name, term)
			}
		}
	}
	tiers := strings.Join(strings.Fields(captureStdout(t, printTiersHelp)), " ")
	for _, term := range []string{"Venice, NanoGPT and Phala Cloud", "AMD SEV-SNP", "Gateway REPORTDATA binds the client nonce and route evidence"} {
		if !strings.Contains(tiers, term) {
			t.Errorf("tier help omits %s", term)
		}
	}
}

func TestQuotePlatformHelp(t *testing.T) {
	for _, name := range []string{attestation.FactorTEEQuoteStructure, attestation.FactorGWQuoteStructure} {
		f, ok := findFactorByName(name)
		for _, term := range []string{"QuoteV4", "QuoteV5", "SEV-SNP"} {
			if !ok || !strings.Contains(f.Description, term) {
				t.Errorf("%s omits %s", name, term)
			}
		}
	}
}

func TestACIKeyCustodyHelp(t *testing.T) {
	f, ok := findFactorByName(attestation.FactorACIKeyCustody)
	if !ok {
		t.Fatal("missing aci_key_custody help")
	}
	for _, term := range []string{
		"compatibility", "canonical v2", "canonical v2.1",
		"unlisted root and measured application ID pair",
		attestation.FactorACIKeysetBinding,
		"Never waives expired, over-365-day, malformed, or invalid-signature keysets",
	} {
		if !strings.Contains(f.Description, term) {
			t.Errorf("aci_key_custody help omits %q", term)
		}
	}
}

func TestNVSwitchBindingHelp(t *testing.T) {
	f, ok := findFactorByName(attestation.FactorNVSwitchBinding)
	if !ok {
		t.Fatal("missing nvswitch_binding help")
	}
	for _, term := range []string{
		"Passes when GPU evidence is bound in REPORTDATA",
		"does not require NVSwitch",
		"Fails when NVSwitch is expected",
		"rejects all device evidence items",
		"Not applicable",
	} {
		if !strings.Contains(f.Description, term) {
			t.Errorf("nvswitch_binding help omits %q", term)
		}
	}
	if strings.Contains(f.Description, "skips when the GPU topology does not use NVSwitch") {
		t.Error("nvswitch_binding help retains inverted skip wording")
	}
}
