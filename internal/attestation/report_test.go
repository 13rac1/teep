package attestation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
)

// buildMinimalRaw returns a RawAttestation with the given fields populated.
func buildMinimalRaw(nonce Nonce, signingKey string) *RawAttestation {
	return &RawAttestation{
		Verified:      true,
		Nonce:         nonce.Hex(),
		Model:         "test-model",
		TEEProvider:   "TDX",
		SigningKey:    signingKey,
		IntelQuote:    "dGVzdA==", // base64("test") — not a real quote
		NvidiaPayload: "",
	}
}

// validSigningKey returns a freshly generated secp256k1 public key in 130-char hex.
func validSigningKey(t *testing.T) string {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return hex.EncodeToString(priv.PubKey().SerializeUncompressed())
}

func bytesFromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

// assertSingleFactor asserts that results has exactly 1 element with the expected status.
// Returns the FactorResult for further checks.
func assertSingleFactor(t *testing.T, results []FactorResult, want Status) FactorResult {
	t.Helper()
	if len(results) != 1 {
		t.Fatalf("got %d results, want 1", len(results))
	}
	if results[0].Status != want {
		t.Errorf("status = %s, want %s; detail: %s", results[0].Status, want, results[0].Detail)
	}
	return results[0]
}

// assertFactor finds a factor by name in a multi-result slice and asserts its status.
func assertFactor(t *testing.T, results []FactorResult, name string, want Status) FactorResult {
	t.Helper()
	for _, f := range results {
		if f.Name == name {
			if f.Status != want {
				t.Errorf("factor %q: status = %s, want %s; detail: %s", name, f.Status, want, f.Detail)
			}
			return f
		}
	}
	names := make([]string, len(results))
	for i, f := range results {
		names[i] = f.Name
	}
	t.Fatalf("factor %q not found in results (have: %v)", name, names)
	return FactorResult{}
}

// findFactor is a test helper that locates a factor by name in the report.
// It fails the test if the factor is not found.
func findFactor(t *testing.T, report *VerificationReport, name string) FactorResult {
	t.Helper()
	for _, f := range report.Factors {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("factor %q not found in report (factors: %v)", name, factorNames(report))
	return FactorResult{}
}

func factorNames(r *VerificationReport) []string {
	names := make([]string, len(r.Factors))
	for i, f := range r.Factors {
		names[i] = f.Name
	}
	return names
}

// allExcept returns KnownFactors minus the given names. This builds an
// AllowFail list that enforces only the excluded factors.
func allExcept(exclude ...string) []string {
	ex := make(map[string]bool, len(exclude))
	for _, n := range exclude {
		ex[n] = true
	}
	var out []string
	for _, n := range KnownFactors {
		if !ex[n] {
			out = append(out, n)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// BuildReport-level tests (cross-cutting concerns)
// ---------------------------------------------------------------------------

// TestBuildReportFactorCount ensures exactly 46 factors are produced.
func TestBuildReportFactorCount(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "test-model", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	if len(report.Factors) != 46 {
		t.Errorf("factor count: got %d, want 46", len(report.Factors))
	}
}

// TestBuildReportTotals verifies the Passed/Failed/Skipped tallies are consistent.
func TestBuildReportTotals(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "test-model", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	total := report.Passed + report.Failed + report.Skipped + report.NotApplicableCount
	if total != len(report.Factors) {
		t.Errorf("tallies sum to %d, want %d", total, len(report.Factors))
	}

	// Recount manually.
	passed, failed, skipped, notApplicable := 0, 0, 0, 0
	for _, f := range report.Factors {
		switch f.Status {
		case Pass:
			passed++
		case Fail:
			failed++
		case Skip:
			skipped++
		case NotApplicable:
			notApplicable++
		}
	}
	if report.Passed != passed || report.Failed != failed || report.Skipped != skipped || report.NotApplicableCount != notApplicable {
		t.Errorf("tally mismatch: got P=%d/F=%d/S=%d/NA=%d, manual count P=%d/F=%d/S=%d/NA=%d",
			report.Passed, report.Failed, report.Skipped, report.NotApplicableCount,
			passed, failed, skipped, notApplicable)
	}
}

// TestBuildReportInapplicableOverride verifies the applicability override.
func TestBuildReportInapplicableOverride(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))

	inapplicable := InapplicableFactors{
		"nvidia_payload_present":    "test: not applicable",
		"nvidia_signature":          "test: not applicable",
		"nvidia_claims":             "test: not applicable",
		"nvidia_nonce_client_bound": "test: not applicable",
		"nvidia_nras_verified":      "test: not applicable",
	}

	report := BuildReport(&ReportInput{
		Provider:     "venice",
		Model:        "test-model",
		Raw:          raw,
		Nonce:        nonce,
		AllowFail:    DefaultAllowFail,
		Inapplicable: inapplicable,
	})

	// All 5 nvidia factors must be NotApplicable.
	for _, name := range []string{
		"nvidia_payload_present", "nvidia_signature", "nvidia_claims",
		"nvidia_nonce_client_bound", "nvidia_nras_verified",
	} {
		f := findFactor(t, report, name)
		if f.Status != NotApplicable {
			t.Errorf("factor %s: got %s, want NotApplicable", name, f.Status)
		}
		if f.Detail != "test: not applicable" {
			t.Errorf("factor %s detail: got %q, want %q", name, f.Detail, "test: not applicable")
		}
	}

	// NotApplicable factors must not appear in the score denominator.
	scoreDenom := report.Passed + report.Failed + report.Skipped
	if report.NotApplicableCount != 19 {
		t.Errorf("NotApplicableCount: got %d, want 19", report.NotApplicableCount)
	}
	if scoreDenom+report.NotApplicableCount != len(report.Factors) {
		t.Errorf("score denominator (%d) + N/A (%d) != total factors (%d)",
			scoreDenom, report.NotApplicableCount, len(report.Factors))
	}

	// Non-inapplicable factors must retain their original status.
	f := findFactor(t, report, "nonce_match")
	if f.Status != Pass {
		t.Errorf("nonce_match: got %s, want Pass (should not be overridden)", f.Status)
	}

	// The above assertions prove NotApplicable factors cannot contribute to
	// Blocked() — Blocked() checks Status == Fail && Enforced, and N/A != Fail.
}

// TestBuildReportEnforcedFlags verifies Enforced is set for factors NOT in AllowFail.
func TestBuildReportEnforcedFlags(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	allowFailSet := make(map[string]bool)
	for _, name := range DefaultAllowFail {
		allowFailSet[name] = true
	}

	for _, f := range report.Factors {
		wantEnforced := !allowFailSet[f.Name]
		if f.Enforced != wantEnforced {
			t.Errorf("factor %q: Enforced=%v, want %v", f.Name, f.Enforced, wantEnforced)
		}
	}
}

// TestBlockedReturnsTrue verifies Blocked is true when an enforced factor fails.
func TestBlockedReturnsTrue(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.Nonce = "" // force nonce_match to fail

	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	if !report.Blocked() {
		t.Error("Blocked() returned false when enforced nonce_match is failing")
	}
}

// TestBlockedFactorsReturnsFailingEnforced verifies BlockedFactors lists all
// enforced factors that failed.
func TestBlockedFactorsReturnsFailingEnforced(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.Nonce = "" // force nonce_match to fail

	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	blocked := report.BlockedFactors()
	if len(blocked) == 0 {
		t.Fatal("BlockedFactors() returned empty slice when Blocked() is true")
	}
	found := false
	for _, f := range blocked {
		if f.Name == "nonce_match" {
			found = true
		}
		if f.Status != Fail {
			t.Errorf("BlockedFactors() returned non-Fail factor %q (status=%v)", f.Name, f.Status)
		}
		if !f.Enforced {
			t.Errorf("BlockedFactors() returned non-enforced factor %q", f.Name)
		}
	}
	if !found {
		t.Error("BlockedFactors() did not include nonce_match")
	}
}

// TestBlockedFactorsReturnsNilWhenNotBlocked verifies BlockedFactors is nil
// when all factors are in allow_fail (nothing enforced).
func TestBlockedFactorsReturnsNilWhenNotBlocked(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: KnownFactors})

	if blocked := report.BlockedFactors(); blocked != nil {
		t.Errorf("BlockedFactors() returned %v, want nil", blocked)
	}
}

// TestBlockedReturnsFalse verifies Blocked is false when all factors are allow_fail.
func TestBlockedReturnsFalse(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: KnownFactors})

	if report.Blocked() {
		t.Error("Blocked() returned true with all factors allowed to fail")
	}
}

// TestVerificationReportMetadata checks provider, model, and timestamp are set.
func TestVerificationReportMetadata(t *testing.T) {
	before := time.Now()
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "e2ee-qwen3", Raw: raw, Nonce: nonce})
	after := time.Now()

	if report.Provider != "venice" {
		t.Errorf("Provider: got %q, want %q", report.Provider, "venice")
	}
	if report.Model != "e2ee-qwen3" {
		t.Errorf("Model: got %q, want %q", report.Model, "e2ee-qwen3")
	}
	if report.Timestamp.Before(before) || report.Timestamp.After(after) {
		t.Errorf("Timestamp %v outside window [%v, %v]", report.Timestamp, before, after)
	}
}

func TestDefaultAllowFailExcludesSupplyChainFactors(t *testing.T) {
	// Supply-chain factors must be enforced, i.e. NOT in DefaultAllowFail.
	mustEnforce := []string{
		"sigstore_verification",
		"build_transparency_log",
	}
	allowFailSet := make(map[string]bool, len(DefaultAllowFail))
	for _, f := range DefaultAllowFail {
		allowFailSet[f] = true
	}
	for _, f := range mustEnforce {
		if allowFailSet[f] {
			t.Errorf("DefaultAllowFail should not contain %q (must be enforced)", f)
		}
	}
}

func TestOnlineFactorsAreKnown(t *testing.T) {
	known := make(map[string]bool, len(KnownFactors))
	for _, f := range KnownFactors {
		known[f] = true
	}
	for _, f := range OnlineFactors {
		if !known[f] {
			t.Errorf("OnlineFactors contains unknown factor %q", f)
		}
	}
}

func TestWithOfflineAllowFail(t *testing.T) {
	// Starting from an empty list, should return exactly OnlineFactors.
	result := WithOfflineAllowFail(nil)
	if len(result) != len(OnlineFactors) {
		t.Fatalf("WithOfflineAllowFail(nil): got %d entries, want %d", len(result), len(OnlineFactors))
	}
	resultSet := make(map[string]bool, len(result))
	for _, f := range result {
		resultSet[f] = true
	}
	for _, f := range OnlineFactors {
		if !resultSet[f] {
			t.Errorf("WithOfflineAllowFail(nil): missing %q", f)
		}
	}
}

func TestWithOfflineAllowFailNoDuplicates(t *testing.T) {
	// If the input already contains some OnlineFactors, they should not
	// be duplicated.
	input := []string{"intel_pcs_collateral", "tee_hardware_config"}
	result := WithOfflineAllowFail(input)
	seen := make(map[string]int, len(result))
	for _, f := range result {
		seen[f]++
	}
	for f, count := range seen {
		if count > 1 {
			t.Errorf("WithOfflineAllowFail duplicated %q (%d times)", f, count)
		}
	}
	// Should contain both original entries and all OnlineFactors.
	resultSet := make(map[string]bool, len(result))
	for _, f := range result {
		resultSet[f] = true
	}
	if !resultSet["tee_hardware_config"] {
		t.Error("original entry tee_hardware_config missing")
	}
	for _, f := range OnlineFactors {
		if !resultSet[f] {
			t.Errorf("missing online factor %q", f)
		}
	}
}

func TestWithOfflineAllowFailDoesNotMutateInput(t *testing.T) {
	input := []string{"tee_hardware_config"}
	inputCopy := append([]string(nil), input...)
	_ = WithOfflineAllowFail(input)
	if len(input) != len(inputCopy) || input[0] != inputCopy[0] {
		t.Error("WithOfflineAllowFail mutated the input slice")
	}
}

func TestOfflineModeEnforcesTDXGatewayCertChainAndSignature(t *testing.T) {
	for _, f := range OnlineFactors {
		if f == FactorGWCertChain || f == FactorGWQuoteSignature {
			t.Fatalf("OnlineFactors must not waive %q offline", f)
		}
	}

	nonce := NewNonce()
	allowFail := WithOfflineAllowFail(nil)

	// A TDX gateway verifies cert chain and quote signature locally, so
	// invalid values must still block in --offline mode.
	tdxReport := BuildReport(&ReportInput{
		Provider:     "nearcloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewayIntelQuote: "deadbeef"},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    allowFail,
		GatewayTDX: &TDXVerifyResult{
			CertChainErr: errors.New("untrusted root"),
			SignatureErr: errors.New("bad quote signature"),
		},
		Inapplicable: DefaultInapplicableFactors(),
	})
	for _, name := range []string{FactorGWCertChain, FactorGWQuoteSignature} {
		f := findFactor(t, tdxReport, name)
		if f.Status != Fail || !f.Enforced {
			t.Errorf("TDX offline %s = (status=%v, enforced=%t), want (Fail, true)", name, f.Status, f.Enforced)
		}
	}

	// An offline AMD SEV-SNP gateway with default TinfoilCloud policy emits
	// Skip (not promoted to Fail) because TinfoilCloudDefaultAllowFail
	// explicitly allows AMD KDS failures.
	sevReport := BuildReport(&ReportInput{
		Provider:     "tinfoil_v3_cloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewaySEV: &SEVVerifyResult{
			Measurement:    make([]byte, 48),
			OnlineVerified: false,
		},
		Inapplicable: DefaultInapplicableFactors(),
	})
	for _, name := range []string{FactorGWCertChain, FactorGWQuoteSignature} {
		f := findFactor(t, sevReport, name)
		if f.Status != Skip || f.Enforced {
			t.Errorf("SEV-SNP offline %s = (status=%v, enforced=%t), want (Skip, false)", name, f.Status, f.Enforced)
		}
	}
}

func TestOfflineModeGatewayMeasurementPolicy(t *testing.T) {
	for _, f := range OnlineFactors {
		if f == FactorGWMeasurement {
			t.Fatalf("OnlineFactors must not waive %q offline", f)
		}
	}

	nonce := NewNonce()
	goodMeas := []byte(strings.Repeat("\xab", 48))
	goodHex := hex.EncodeToString(goodMeas)
	wrongHex := strings.Repeat("cd", 48)

	// 1. TDX gateway with local gateway_mrtd_allow mismatch must block offline.
	tdxReport := BuildReport(&ReportInput{
		Provider:     "nearcloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewayIntelQuote: "fake"},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    WithOfflineAllowFail(nil),
		GatewayPolicy: MeasurementPolicy{
			MRTDAllow: map[string]struct{}{wrongHex: {}},
		},
		GatewayTDX: &TDXVerifyResult{
			MRTD: goodMeas,
		},
		Inapplicable: DefaultInapplicableFactors(),
	})
	if f := findFactor(t, tdxReport, FactorGWMeasurement); f.Status != Fail || !f.Enforced {
		t.Errorf("TDX offline mismatch %s = (%v, enforced=%v), want (Fail, true)", FactorGWMeasurement, f.Status, f.Enforced)
	}

	// 2. Unpinned tinfoil_v3_cloud --offline (OfflineSkipped=true, no local pin)
	// reports FAIL (allowed) so offline mode stays usable without weakening online defaults.
	sevUnpinned := BuildReport(&ReportInput{
		Provider:     "tinfoil_v3_cloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewaySEV:   &SEVVerifyResult{Measurement: goodMeas},
		TinfoilSC:    &TinfoilSupplyChainResult{OfflineSkipped: true},
		Inapplicable: DefaultInapplicableFactors(),
	})
	if f := findFactor(t, sevUnpinned, FactorGWMeasurement); f.Status != Fail || f.Enforced {
		t.Errorf("SEV-SNP offline unpinned %s = (%v, enforced=%v), want (Fail, false)", FactorGWMeasurement, f.Status, f.Enforced)
	}

	// 3. Pinned tinfoil_v3_cloud --offline with matching gateway_mrtd_allow passes.
	sevPinnedMatch := BuildReport(&ReportInput{
		Provider:      "tinfoil_v3_cloud",
		Model:         "test-model",
		Raw:           &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:         nonce,
		GatewayNonce:  nonce,
		AllowFail:     WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewayPolicy: MeasurementPolicy{MRTDAllow: map[string]struct{}{goodHex: {}}},
		GatewaySEV:    &SEVVerifyResult{Measurement: goodMeas},
		TinfoilSC:     &TinfoilSupplyChainResult{OfflineSkipped: true},
		Inapplicable:  DefaultInapplicableFactors(),
	})
	if f := findFactor(t, sevPinnedMatch, FactorGWMeasurement); f.Status != Pass || !f.Enforced {
		t.Errorf("SEV-SNP offline matching pin %s = (%v, enforced=%v), want (Pass, true)", FactorGWMeasurement, f.Status, f.Enforced)
	}

	// 4. Pinned tinfoil_v3_cloud --offline with mismatching gateway_mrtd_allow blocks.
	sevPinnedMismatch := BuildReport(&ReportInput{
		Provider:      "tinfoil_v3_cloud",
		Model:         "test-model",
		Raw:           &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:         nonce,
		GatewayNonce:  nonce,
		AllowFail:     WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewayPolicy: MeasurementPolicy{MRTDAllow: map[string]struct{}{wrongHex: {}}},
		GatewaySEV:    &SEVVerifyResult{Measurement: goodMeas},
		TinfoilSC:     &TinfoilSupplyChainResult{OfflineSkipped: true},
		Inapplicable:  DefaultInapplicableFactors(),
	})
	if f := findFactor(t, sevPinnedMismatch, FactorGWMeasurement); f.Status != Fail || !f.Enforced {
		t.Errorf("SEV-SNP offline mismatching pin %s = (%v, enforced=%v), want (Fail, true)", FactorGWMeasurement, f.Status, f.Enforced)
	}

	// 5. Corrupt SEV-SNP gateway report must never be waived even with OfflineSkipped.
	sevCorrupt := BuildReport(&ReportInput{
		Provider:     "tinfoil_v3_cloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewaySEV:   &SEVVerifyResult{ParseErr: errors.New("corrupt report")},
		TinfoilSC:    &TinfoilSupplyChainResult{OfflineSkipped: true},
		Inapplicable: DefaultInapplicableFactors(),
	})
	if f := findFactor(t, sevCorrupt, FactorGWMeasurement); f.Status != Fail || !f.Enforced {
		t.Errorf("SEV-SNP offline corrupt report %s = (%v, enforced=%v), want (Fail, true)", FactorGWMeasurement, f.Status, f.Enforced)
	}

	// 6. Online Sigstore mismatch (OfflineSkipped=false) must never be waived.
	sevSigstoreMismatch := BuildReport(&ReportInput{
		Provider:     "tinfoil_v3_cloud",
		Model:        "test-model",
		Raw:          &RawAttestation{GatewaySEVReportBytes: make([]byte, 1184)},
		Nonce:        nonce,
		GatewayNonce: nonce,
		AllowFail:    WithOfflineAllowFail(TinfoilCloudDefaultAllowFail),
		GatewaySEV:   &SEVVerifyResult{Measurement: goodMeas},
		TinfoilSC:    &TinfoilSupplyChainResult{CodeMatchErr: errors.New("measurement mismatch")},
		Inapplicable: DefaultInapplicableFactors(),
	})
	if f := findFactor(t, sevSigstoreMismatch, FactorGWMeasurement); f.Status != Fail || !f.Enforced {
		t.Errorf("SEV-SNP Sigstore mismatch %s = (%v, enforced=%v), want (Fail, true)", FactorGWMeasurement, f.Status, f.Enforced)
	}
}

func TestWithAllowFailAddsNewFactor(t *testing.T) {
	input := []string{"tee_hardware_config"}
	result := WithAllowFail(input, "e2ee_usable")
	if len(result) != 2 {
		t.Fatalf("got %d entries, want 2", len(result))
	}
	if result[0] != "tee_hardware_config" || result[1] != "e2ee_usable" {
		t.Errorf("got %v, want [tee_hardware_config e2ee_usable]", result)
	}
}

func TestWithAllowFailDeduplicates(t *testing.T) {
	input := []string{"tee_hardware_config", "e2ee_usable"}
	result := WithAllowFail(input, "e2ee_usable")
	if len(result) != 2 {
		t.Fatalf("got %d entries, want 2 (no duplicate)", len(result))
	}
}

func TestWithAllowFailDoesNotMutateInput(t *testing.T) {
	input := []string{"tee_hardware_config"}
	inputCopy := append([]string(nil), input...)
	_ = WithAllowFail(input, "e2ee_usable")
	if len(input) != len(inputCopy) || input[0] != inputCopy[0] {
		t.Error("WithAllowFail mutated the input slice")
	}
}

func TestWithAllowFailNilInput(t *testing.T) {
	result := WithAllowFail(nil, "e2ee_usable")
	if len(result) != 1 || result[0] != "e2ee_usable" {
		t.Errorf("got %v, want [e2ee_usable]", result)
	}
}

// ---------------------------------------------------------------------------
// Direct evaluator tests
// ---------------------------------------------------------------------------

func TestEvalNonceMatch(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name string
		raw  *RawAttestation
		want Status
	}{
		{"pass", buildMinimalRaw(nonce, sigKey), Pass},
		{"mismatch", func() *RawAttestation { r := buildMinimalRaw(nonce, sigKey); r.Nonce = NewNonce().Hex(); return r }(), Fail},
		{"absent", func() *RawAttestation { r := buildMinimalRaw(nonce, sigKey); r.Nonce = ""; return r }(), Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assertSingleFactor(t, evalNonceMatch(&ReportInput{Raw: tc.raw, Nonce: nonce}), tc.want)
		})
	}
}

// A response that echoes no nonce fails nonce_match with the reason, and
// names the factor that checks the client nonce.
func TestEvalNonceMatch_NotEchoed(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.Nonce = ""
	raw.BackendFormat = FormatChutes
	raw.NonceSource = NonceSourceNotEchoed
	f := assertSingleFactor(t, evalNonceMatch(&ReportInput{Raw: raw, Nonce: nonce}), Fail)
	if f.Detail != "no echoed nonce; freshness rests on tee_reportdata_binding" {
		t.Errorf("detail = %q", f.Detail)
	}

	// A format that copies nonce_source from the response cannot choose the
	// no-echo detail.
	raw.BackendFormat = FormatDstack
	f = assertSingleFactor(t, evalNonceMatch(&ReportInput{Raw: raw, Nonce: nonce}), Fail)
	if f.Detail != "nonce field absent from attestation response" {
		t.Errorf("dstack raw with nonce_source not_echoed: detail = %q", f.Detail)
	}
}

func TestEvalNonceMatch_WithNonceSource(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.NonceSource = "enclave"
	f := assertSingleFactor(t, evalNonceMatch(&ReportInput{Raw: raw, Nonce: nonce}), Pass)
	if !strings.Contains(f.Detail, "enclave-supplied") {
		t.Errorf("detail %q should contain 'enclave-supplied'", f.Detail)
	}
}

// A nonce that only an unverified body of the Chutes evidence states fails,
// although it equals the client nonce. The other nonce sources compare the
// nonce as before, and a format that copies nonce_source from the response
// cannot choose the attested-body result.
func TestEvalNonceMatch_AttestedBody(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	for _, tc := range []struct {
		name   string
		format BackendFormat
		source string
		want   Status
	}{
		{"attested_body", FormatChutes, NonceSourceAttestedBody, Fail},
		{"attested_body_dstack", FormatDstack, NonceSourceAttestedBody, Pass},
		{"client", FormatDstack, "client", Pass},
		{"server", FormatDstack, "server", Pass},
		{"aci_session", FormatDstack, "aci_session", Pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			raw.BackendFormat = tc.format
			raw.NonceSource = tc.source
			f := assertSingleFactor(t, evalNonceMatch(&ReportInput{Raw: raw, Nonce: nonce}), tc.want)
			if tc.want == Fail && f.Detail != "nonce stated in an unverified body; no quote binds it" {
				t.Errorf("detail = %q", f.Detail)
			}
		})
	}
}

func TestEvalTDXQuotePresent(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name  string
		quote string
		want  Status
	}{
		{"present", "dGVzdA==", Pass},
		{"absent", "", Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			raw.IntelQuote = tc.quote
			assertSingleFactor(t, evalTEEQuotePresent(&ReportInput{Raw: raw}), tc.want)
		})
	}
}

func TestEvalSigningKeyPresent(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name string
		key  string
		want Status
	}{
		{"present", sigKey, Pass},
		{"absent", "", Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, tc.key)
			assertSingleFactor(t, evalSigningKeyPresent(&ReportInput{Raw: raw}), tc.want)
		})
	}
}

func TestEvalResponseSchema(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name    string
		unknown []string
		missing []string
		want    Status
		detail  string // substring expected in Detail
	}{
		{"pass", nil, nil, Pass, "matches expected schema"},
		{"unknown", []string{"bogus_field", "extra"}, nil, Fail, "unknown fields"},
		{"missing", nil, []string{"nonce", "model"}, Fail, "missing fields"},
		{"both", []string{"extra"}, []string{"nonce"}, Fail, "unknown fields"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			raw.UnknownFields = tc.unknown
			raw.MissingFields = tc.missing
			f := assertSingleFactor(t, evalResponseSchema(&ReportInput{Raw: raw}), tc.want)
			if !strings.Contains(f.Detail, tc.detail) {
				t.Errorf("detail %q does not contain %q", f.Detail, tc.detail)
			}
		})
	}
}

func TestEvalResponseSchema_TinfoilEnforced(t *testing.T) {
	// The Tinfoil parser reads the document Tinfoil serves and rejects a
	// member it cannot account for, so response_schema is enforced.
	if slices.Contains(TinfoilCloudDefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema is allowed to fail in TinfoilCloudDefaultAllowFail")
	}
	if slices.Contains(TinfoilDirectDefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema is allowed to fail in TinfoilDirectDefaultAllowFail")
	}
}

func TestEvalResponseSchema_OtherProvidersAllowFail(t *testing.T) {
	// FactorResponseSchema should be in allow_fail lists (warn-and-continue
	// behavior).
	if !slices.Contains(DefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema missing from DefaultAllowFail")
	}
	if !slices.Contains(NearcloudDefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema missing from NearcloudDefaultAllowFail")
	}
	if !slices.Contains(NeardirectDefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema missing from NeardirectDefaultAllowFail")
	}
	if !slices.Contains(ChutesDefaultAllowFail, FactorResponseSchema) {
		t.Error("FactorResponseSchema missing from ChutesDefaultAllowFail")
	}
}

func TestEvalTDXParseDependent(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("nil_tdx_all_fail", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		results := evalTEEParseDependent(&ReportInput{Raw: raw})
		if len(results) != 4 {
			t.Fatalf("got %d results, want 4", len(results))
		}
		for _, name := range []string{"tee_quote_structure", "tee_cert_chain", "tee_quote_signature", "tee_debug_disabled"} {
			assertFactor(t, results, name, Fail)
		}
	})

	t.Run("all_pass", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{TeeTCBSVN: make([]byte, 16)}
		results := evalTEEParseDependent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx})
		if len(results) != 4 {
			t.Fatalf("got %d results, want 4", len(results))
		}
		for _, name := range []string{"tee_quote_structure", "tee_cert_chain", "tee_quote_signature", "tee_debug_disabled"} {
			assertFactor(t, results, name, Pass)
		}
	})

	t.Run("debug_enabled", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{DebugEnabled: true, TeeTCBSVN: make([]byte, 16)}
		results := evalTEEParseDependent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx})
		f := assertFactor(t, results, "tee_debug_disabled", Fail)
		if !strings.Contains(f.Detail, "debug") {
			t.Errorf("detail should mention debug: %s", f.Detail)
		}
	})

	t.Run("cert_chain_err", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{CertChainErr: errors.New("expired"), TeeTCBSVN: make([]byte, 16)}
		results := evalTEEParseDependent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx})
		assertFactor(t, results, "tee_cert_chain", Fail)
	})

	t.Run("signature_err", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{SignatureErr: errors.New("bad sig"), TeeTCBSVN: make([]byte, 16)}
		results := evalTEEParseDependent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx})
		assertFactor(t, results, "tee_quote_signature", Fail)
	})

	t.Run("parse_err_skips_chain_sig_debug", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{ParseErr: errors.New("bad quote")}
		results := evalTEEParseDependent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx})
		assertFactor(t, results, "tee_quote_structure", Fail)
		assertFactor(t, results, "tee_cert_chain", Skip)
		assertFactor(t, results, "tee_quote_signature", Skip)
		assertFactor(t, results, "tee_debug_disabled", Skip)
	})
}

func TestEvalTDXQuoteStructure(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass_no_policy", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		results := evalTEEParseDependent(&ReportInput{
			Raw: raw, Nonce: nonce, TDX: tdx,
		})
		f := assertFactor(t, results, "tee_quote_structure", Pass)
		if !strings.Contains(f.Detail, "valid") {
			t.Errorf("detail should mention valid: %s", f.Detail)
		}
	})

	t.Run("mrtd_mismatch_no_longer_fails_structure", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		results := evalTEEParseDependent(&ReportInput{
			Raw: raw, Nonce: nonce, TDX: tdx,
			Policy: MeasurementPolicy{
				MRTDAllow: map[string]struct{}{strings.Repeat("aa", 48): {}},
			},
		})
		// tee_quote_structure should pass — measurement checks moved to tee_measurement
		assertFactor(t, results, "tee_quote_structure", Pass)
	})
}

func TestEvalTDXMeasurement(t *testing.T) {
	t.Run("skip_no_policy", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		assertSingleFactor(t, evalTEEMeasurement(&ReportInput{TDX: tdx}), Skip)
	})

	t.Run("skip_no_tdx", func(t *testing.T) {
		assertSingleFactor(t, evalTEEMeasurement(&ReportInput{}), Skip)
	})

	t.Run("mrtd_mismatch", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		f := assertSingleFactor(t, evalTEEMeasurement(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				MRTDAllow: map[string]struct{}{strings.Repeat("aa", 48): {}},
			},
		}), Fail)
		if !strings.Contains(f.Detail, "MRTD") {
			t.Errorf("detail should mention MRTD: %s", f.Detail)
		}
	})

	t.Run("mrseam_mismatch", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		f := assertSingleFactor(t, evalTEEMeasurement(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				MRTDAllow:   map[string]struct{}{strings.Repeat("11", 48): {}},
				MRSeamAllow: map[string]struct{}{strings.Repeat("bb", 48): {}},
			},
		}), Fail)
		if !strings.Contains(f.Detail, "MRSEAM") {
			t.Errorf("detail should mention MRSEAM: %s", f.Detail)
		}
	})

	t.Run("pass_both_match", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		f := assertSingleFactor(t, evalTEEMeasurement(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				MRTDAllow:   map[string]struct{}{strings.Repeat("11", 48): {}},
				MRSeamAllow: map[string]struct{}{strings.Repeat("22", 48): {}},
			},
		}), Pass)
		if !strings.Contains(f.Detail, "MRTD/MRSEAM") {
			t.Errorf("detail should mention MRTD/MRSEAM: %s", f.Detail)
		}
	})

	t.Run("pass_mrtd_only", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		f := assertSingleFactor(t, evalTEEMeasurement(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				MRTDAllow: map[string]struct{}{strings.Repeat("11", 48): {}},
			},
		}), Pass)
		if !strings.Contains(f.Detail, "MRTD") {
			t.Errorf("detail should mention MRTD: %s", f.Detail)
		}
	})

	t.Run("pass_mrseam_only", func(t *testing.T) {
		tdx := &TDXVerifyResult{
			MRTD:   bytesFromHex(t, strings.Repeat("11", 48)),
			MRSeam: bytesFromHex(t, strings.Repeat("22", 48)),
		}
		f := assertSingleFactor(t, evalTEEMeasurement(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				MRSeamAllow: map[string]struct{}{strings.Repeat("22", 48): {}},
			},
		}), Pass)
		if !strings.Contains(f.Detail, "MRSEAM") {
			t.Errorf("detail should mention MRSEAM: %s", f.Detail)
		}
	})
}

// A parsed SEV-SNP gateway report has no separate boot measurement:
// gateway_tee_boot_config does not apply, even when the measurement factor
// fails.
func TestEvalGatewayBootConfig_SEVNotApplicable(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewaySEV: &SEVVerifyResult{}}
	f := assertSingleFactor(t, evalGatewayBootConfig(in), NotApplicable)
	if f.Detail != "SEV-SNP has no separate boot measurement; the launch measurement (gateway_tee_measurement) covers it" {
		t.Errorf("detail = %q", f.Detail)
	}
}

func TestEvalTDXHardwareConfig(t *testing.T) {
	makeRTMRs := func(t *testing.T, r0hex string) [4][48]byte {
		t.Helper()
		var rtmrs [4][48]byte
		b := bytesFromHex(t, r0hex)
		copy(rtmrs[0][:], b)
		return rtmrs
	}

	t.Run("skip_no_policy", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48))}
		assertSingleFactor(t, evalTEEHardwareConfig(&ReportInput{TDX: tdx}), Skip)
	})

	t.Run("skip_no_tdx", func(t *testing.T) {
		assertSingleFactor(t, evalTEEHardwareConfig(&ReportInput{}), Skip)
	})

	t.Run("rtmr0_mismatch", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48))}
		f := assertSingleFactor(t, evalTEEHardwareConfig(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					{strings.Repeat("00", 48): {}},
				},
			},
		}), Fail)
		if !strings.Contains(f.Detail, "RTMR[0]") {
			t.Errorf("detail should mention RTMR[0]: %s", f.Detail)
		}
	})

	t.Run("rtmr0_match", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48))}
		assertSingleFactor(t, evalTEEHardwareConfig(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					{strings.Repeat("ab", 48): {}},
				},
			},
		}), Pass)
	})
}

func TestEvalTDXBootConfig(t *testing.T) {
	makeRTMRs := func(t *testing.T, r1hex, r2hex string) [4][48]byte {
		t.Helper()
		var rtmrs [4][48]byte
		copy(rtmrs[1][:], bytesFromHex(t, r1hex))
		copy(rtmrs[2][:], bytesFromHex(t, r2hex))
		return rtmrs
	}

	t.Run("skip_no_policy", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48), strings.Repeat("cd", 48))}
		assertSingleFactor(t, evalTEEBootConfig(&ReportInput{TDX: tdx}), Skip)
	})

	t.Run("skip_no_tdx", func(t *testing.T) {
		assertSingleFactor(t, evalTEEBootConfig(&ReportInput{}), Skip)
	})

	t.Run("rtmr1_mismatch", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48), strings.Repeat("cd", 48))}
		f := assertSingleFactor(t, evalTEEBootConfig(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					nil,
					{strings.Repeat("00", 48): {}},
					nil,
					nil,
				},
			},
		}), Fail)
		if !strings.Contains(f.Detail, "RTMR[1]") {
			t.Errorf("detail should mention RTMR[1]: %s", f.Detail)
		}
	})

	t.Run("rtmr2_mismatch", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48), strings.Repeat("cd", 48))}
		f := assertSingleFactor(t, evalTEEBootConfig(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					nil,
					{strings.Repeat("ab", 48): {}},
					{strings.Repeat("00", 48): {}},
					nil,
				},
			},
		}), Fail)
		if !strings.Contains(f.Detail, "RTMR[2]") {
			t.Errorf("detail should mention RTMR[2]: %s", f.Detail)
		}
	})

	t.Run("pass_both_match", func(t *testing.T) {
		tdx := &TDXVerifyResult{RTMRs: makeRTMRs(t, strings.Repeat("ab", 48), strings.Repeat("cd", 48))}
		assertSingleFactor(t, evalTEEBootConfig(&ReportInput{
			TDX: tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					nil,
					{strings.Repeat("ab", 48): {}},
					{strings.Repeat("cd", 48): {}},
					nil,
				},
			},
		}), Pass)
	})
}

func TestEvalTDXBootConfig_PassRTMR2Only(t *testing.T) {
	// Only RTMR2 configured — loop iteration for i=1 hits `continue`.
	var rtmrs [4][48]byte
	copy(rtmrs[2][:], bytesFromHex(t, strings.Repeat("cd", 48)))
	tdx := &TDXVerifyResult{RTMRs: rtmrs}
	assertSingleFactor(t, evalTEEBootConfig(&ReportInput{
		TDX: tdx,
		Policy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{
				nil,
				nil,
				{strings.Repeat("cd", 48): {}},
				nil,
			},
		},
	}), Pass)
}

func TestEvalTDXReportDataBinding(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name       string
		tdx        *TDXVerifyResult
		wantStatus Status
		wantDetail string
	}{
		{
			"pass_with_detail",
			&TDXVerifyResult{
				TeeTCBSVN:               make([]byte, 16),
				ReportDataBindingDetail: "REPORTDATA binds enclave public key via keccak256-derived address (0xabc123)",
			},
			Pass, "keccak256",
		},
		{
			"fail_no_verifier",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16)},
			Fail, "no REPORTDATA verifier",
		},
		{
			"fail_nil_tdx",
			nil,
			Fail, "no parseable TEE",
		},
		{
			"fail_binding_err",
			&TDXVerifyResult{
				TeeTCBSVN:            make([]byte, 16),
				ReportDataBindingErr: errors.New("mismatch"),
			},
			Fail, "binding failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			f := assertSingleFactor(t, evalTEEReportDataBinding(&ReportInput{
				Raw: raw, Nonce: nonce, TDX: tc.tdx,
			}), tc.wantStatus)
			if tc.wantDetail != "" && !strings.Contains(f.Detail, tc.wantDetail) {
				t.Errorf("detail %q should contain %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestEvalTDXReportDataBinding_EmptySigningKey(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, "")
	tdx := &TDXVerifyResult{TeeTCBSVN: make([]byte, 16)} // ParseErr == nil
	f := assertSingleFactor(t, evalTEEReportDataBinding(&ReportInput{
		Raw: raw, Nonce: nonce, TDX: tdx,
	}), Fail)
	if !strings.Contains(f.Detail, "public key absent") {
		t.Errorf("detail %q should mention 'public key absent'", f.Detail)
	}
}

// ---------------------------------------------------------------------------
// SEV-SNP evaluator unit tests
// ---------------------------------------------------------------------------

func buildSEVInput(sev *SEVVerifyResult) *ReportInput {
	nonce := NewNonce()
	raw := &RawAttestation{
		Verified:       true,
		Nonce:          nonce.Hex(),
		Model:          "test-model",
		TEEHardware:    "amd-sev-snp",
		SEVReportBytes: make([]byte, 1184),
		SigningKey:     "1d4e65f73eabcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	return &ReportInput{
		Raw:   raw,
		Nonce: nonce,
		SEV:   sev,
	}
}

func TestEvalSEVQuotePresent(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{})
		f := assertSingleFactor(t, evalTEEQuotePresent(in), Pass)
		if !strings.Contains(f.Detail, "SEV-SNP") {
			t.Errorf("detail %q should mention SEV-SNP", f.Detail)
		}
	})
	t.Run("absent", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{})
		in.Raw.SEVReportBytes = nil
		in.SEV = nil
		assertSingleFactor(t, evalTEEQuotePresent(in), Fail)
	})
}

func TestEvalSEVParseDependent(t *testing.T) {
	t.Run("parse_err", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{ParseErr: errors.New("bad report")})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_quote_structure", Fail)
		assertFactor(t, results, "tee_cert_chain", Skip)
		assertFactor(t, results, "tee_quote_signature", Skip)
		assertFactor(t, results, "tee_debug_disabled", Skip)
	})

	t.Run("offline_pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			Measurement: make([]byte, 48),
		})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_quote_structure", Pass)
		assertFactor(t, results, "tee_cert_chain", Skip)      // offline
		assertFactor(t, results, "tee_quote_signature", Skip) // offline
		assertFactor(t, results, "tee_debug_disabled", Pass)
	})

	t.Run("online_pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			Measurement:    make([]byte, 48),
			OnlineVerified: true,
		})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_cert_chain", Pass)
		assertFactor(t, results, "tee_quote_signature", Pass)
	})

	t.Run("cert_chain_err", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			Measurement:  make([]byte, 48),
			CertChainErr: errors.New("invalid cert"),
		})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_cert_chain", Fail)
	})

	t.Run("signature_err", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			Measurement:  make([]byte, 48),
			SignatureErr: errors.New("bad signature"),
		})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_quote_signature", Fail)
	})

	t.Run("debug_enabled", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			Measurement:  make([]byte, 48),
			DebugEnabled: true,
		})
		results := evalTEEParseDependent(in)
		assertFactor(t, results, "tee_debug_disabled", Fail)
	})
}

// A failed AMD KDS retrieval fails both factors with a detail that names the
// retrieval. It must not report invalid evidence or offline mode, and a
// rejection of retrieved evidence must not read as a retrieval failure.
func TestEvalSEVParseDependent_FetchErr(t *testing.T) {
	kdsDown := errors.New("dial tcp: i/o timeout")
	for _, tc := range []struct {
		name   string
		sev    *SEVVerifyResult
		status Status
		want   string
		reject []string
	}{
		{"fetch_err", &SEVVerifyResult{FetchErr: kdsDown}, Fail, "SEV-SNP certificate retrieval failed", []string{"invalid", "offline mode", "AMD KDS"}},
		{"cert_chain_err", &SEVVerifyResult{CertChainErr: errors.New("bad cert"), SignatureErr: errors.New("bad cert")}, Fail, "", []string{"retrieval"}},
		{"offline", &SEVVerifyResult{}, Skip, "offline mode", []string{"retrieval"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.sev.Measurement = make([]byte, 48)
			core := evalTEEParseDependent(buildSEVInput(tc.sev))
			gw := evalGatewayParseDependent(&ReportInput{GatewaySEV: tc.sev})
			for _, f := range []FactorResult{
				assertFactor(t, core, FactorTEECertChain, tc.status),
				assertFactor(t, core, FactorTEEQuoteSignature, tc.status),
				assertFactor(t, gw, FactorGWCertChain, tc.status),
				assertFactor(t, gw, FactorGWQuoteSignature, tc.status),
			} {
				if !strings.Contains(f.Detail, tc.want) {
					t.Errorf("%s detail %q does not contain %q", f.Name, f.Detail, tc.want)
				}
				for _, word := range tc.reject {
					if strings.Contains(f.Detail, word) {
						t.Errorf("%s detail %q contains %q", f.Name, f.Detail, word)
					}
				}
			}
		})
	}
}

func TestEvalSEVMeasurement(t *testing.T) {
	meas := strings.Repeat("ab", 48)
	measBytes, _ := hex.DecodeString(meas)

	t.Run("no_policy", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{Measurement: measBytes})
		in.Policy = MeasurementPolicy{}
		assertSingleFactor(t, evalTEEMeasurement(in), Skip)
	})

	t.Run("match", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{Measurement: measBytes})
		in.Policy = MeasurementPolicy{MRTDAllow: map[string]struct{}{meas: {}}}
		assertSingleFactor(t, evalTEEMeasurement(in), Pass)
	})

	t.Run("mismatch", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{Measurement: measBytes})
		in.Policy = MeasurementPolicy{MRTDAllow: map[string]struct{}{strings.Repeat("cd", 48): {}}}
		assertSingleFactor(t, evalTEEMeasurement(in), Fail)
	})
}

func TestEvalSEVHardwareConfig(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{GuestPolicy: 0x30000})
		f := assertSingleFactor(t, evalTEEHardwareConfig(in), Pass)
		if !strings.Contains(f.Detail, "guest policy valid") {
			t.Errorf("detail %q should mention guest policy valid", f.Detail)
		}
	})

	t.Run("fail_policy_err", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{PolicyErr: errors.New("debug must be disabled")})
		assertSingleFactor(t, evalTEEHardwareConfig(in), Fail)
	})
}

// SEV-SNP has no separate boot measurement: the factor does not apply, and
// tee_measurement carries the result.
func TestEvalSEVBootConfig(t *testing.T) {
	in := buildSEVInput(&SEVVerifyResult{})
	f := assertSingleFactor(t, evalTEEBootConfig(in), NotApplicable)
	if !strings.Contains(f.Detail, "launch measurement") {
		t.Errorf("detail %q should mention launch measurement", f.Detail)
	}
}

func TestEvalSEVReportDataBinding(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			ReportDataBindingDetail: "verified binding",
		})
		assertSingleFactor(t, evalTEEReportDataBinding(in), Pass)
	})

	t.Run("fail_binding_err", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			ReportDataBindingErr: errors.New("mismatch"),
		})
		assertSingleFactor(t, evalTEEReportDataBinding(in), Fail)
	})

	t.Run("fail_no_detail", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{})
		f := assertSingleFactor(t, evalTEEReportDataBinding(in), Fail)
		if !strings.Contains(f.Detail, "no REPORTDATA verifier") {
			t.Errorf("detail %q should mention no verifier", f.Detail)
		}
	})

	t.Run("fail_no_signing_key", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{ReportDataBindingDetail: "ok"})
		in.Raw.SigningKey = ""
		f := assertSingleFactor(t, evalTEEReportDataBinding(in), Fail)
		if !strings.Contains(f.Detail, "public key absent") {
			t.Errorf("detail %q should mention public key absent", f.Detail)
		}
	})
}

func TestEvalSEVTCBCurrent(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			CurrentTCB: SEVTCBVersion{BlSpl: 0x0a, SnpSpl: 0x17, UcodeSpl: 0x54},
		})
		f := assertSingleFactor(t, evalTEETCBCurrent(in), Pass)
		if !strings.Contains(f.Detail, "meets minimums") {
			t.Errorf("detail %q should mention meets minimums", f.Detail)
		}
	})

	t.Run("fail", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			TCBErr: errors.New("BlSpl too low"),
		})
		assertSingleFactor(t, evalTEETCBCurrent(in), Fail)
	})
}

func TestEvalSEVTCBNotRevoked(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{})
		assertSingleFactor(t, evalTEETCBNotRevoked(in), Pass)
	})

	t.Run("fail", func(t *testing.T) {
		in := buildSEVInput(&SEVVerifyResult{
			TCBErr: errors.New("TCB revoked"),
		})
		assertSingleFactor(t, evalTEETCBNotRevoked(in), Fail)
	})
}

func TestEvalIntelPCSCollateral_SEV(t *testing.T) {
	in := buildSEVInput(&SEVVerifyResult{})
	f := assertSingleFactor(t, evalIntelPCSCollateral(in), Skip)
	if !strings.Contains(f.Detail, "AMD KDS") {
		t.Errorf("detail %q should mention AMD KDS", f.Detail)
	}
}

func TestEvalIntelPCSCollateral(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name string
		tdx  *TDXVerifyResult
		want Status
	}{
		{"skip_nil_tdx", nil, Skip},
		{"pass_with_tcb_status", &TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: "UpToDate"}, Pass},
		{"skip_offline", &TDXVerifyResult{TeeTCBSVN: make([]byte, 16)}, Skip},
		{"skip_collateral_err", &TDXVerifyResult{TeeTCBSVN: make([]byte, 16), CollateralErr: errors.New("network error")}, Skip},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			assertSingleFactor(t, evalIntelPCSCollateral(&ReportInput{
				Raw: raw, Nonce: nonce, TDX: tc.tdx,
			}), tc.want)
		})
	}
}

func TestEvalTDXTCBCurrent(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name       string
		tdx        *TDXVerifyResult
		want       Status
		wantDetail string
	}{
		{
			"up_to_date",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusUpToDate, AdvisoryIDs: []string{"INTEL-SA-00837"}},
			Pass, "UpToDate",
		},
		{
			"sw_hardening_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusSwHardeningNeeded, AdvisoryIDs: []string{"INTEL-SA-00960"}},
			Fail, "INTEL-SA-00960",
		},
		{
			"configuration_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusConfigurationNeeded},
			Fail, "ConfigurationNeeded",
		},
		{
			"configuration_and_sw_hardening_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded},
			Fail, "ConfigurationAndSWHardeningNeeded",
		},
		{
			"relaunch_advised_configuration_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded},
			Fail, "RelaunchAdvisedConfigurationNeeded",
		},
		{
			"out_of_date",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusOutOfDate},
			Fail, "OutOfDate",
		},
		{
			"out_of_date_configuration_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusOutOfDateConfigurationNeeded},
			Fail, "OutOfDateConfigurationNeeded",
		},
		{
			"revoked",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusRevoked},
			Fail, "Revoked",
		},
		{
			"online_missing_status_fails_closed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16)},
			Fail, "missing or unknown",
		},
		{
			"unknown_status_fails_closed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: "UnknownFutureStatus"},
			Fail, "missing or unknown",
		},
		{
			"collateral_err_overrides_status",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusUpToDate, CollateralErr: errors.New("pcs invalid")},
			Fail, "pcs invalid",
		},
		{
			"offline_shows_svn",
			&TDXVerifyResult{TeeTCBSVN: []byte{0x07, 0x01, 0x03, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, offline: true},
			Skip, "TEE_TCB_SVN",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			f := assertSingleFactor(t, evalTEETCBCurrent(&ReportInput{
				Raw: raw, Nonce: nonce, TDX: tc.tdx,
			}), tc.want)
			if tc.wantDetail != "" && !strings.Contains(f.Detail, tc.wantDetail) {
				t.Errorf("detail %q should contain %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestEvalTDXTCBNotRevoked(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name       string
		tdx        *TDXVerifyResult
		want       Status
		wantDetail string
	}{
		{
			"pass_up_to_date",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusUpToDate},
			Pass, "not Revoked",
		},
		{
			"pass_sw_hardening_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusSwHardeningNeeded},
			Pass, "not Revoked",
		},
		{
			"pass_configuration_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusConfigurationNeeded},
			Pass, "not Revoked",
		},
		{
			"pass_relaunch_advised_configuration_needed",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded},
			Pass, "not Revoked",
		},
		{
			"pass_out_of_date",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusOutOfDate},
			Pass, "not Revoked",
		},
		{
			"fail_revoked",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusRevoked},
			Fail, "Revoked",
		},
		{
			"fail_unknown_status",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: "UnknownFutureStatus"},
			Fail, "missing or unknown",
		},
		{
			"fail_online_missing_status",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16)},
			Fail, "missing or unknown",
		},
		{
			"skip_nil_tdx",
			nil,
			Skip, "no parseable TEE",
		},
		{
			"skip_offline",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), offline: true},
			Skip, "offline",
		},
		{
			"fail_collateral_err",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), CollateralErr: errors.New("timeout")},
			Fail, "collateral verification failed",
		},
		{
			"fail_collateral_err_overrides_status",
			&TDXVerifyResult{TeeTCBSVN: make([]byte, 16), TcbStatus: pcs.TcbComponentStatusUpToDate, CollateralErr: errors.New("timeout")},
			Fail, "collateral verification failed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			f := assertSingleFactor(t, evalTEETCBNotRevoked(&ReportInput{
				Raw: raw, Nonce: nonce, TDX: tc.tdx,
			}), tc.want)
			if tc.wantDetail != "" && !strings.Contains(f.Detail, tc.wantDetail) {
				t.Errorf("detail %q should contain %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestEvalNvidiaPayloadPresent(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name    string
		payload string
		want    Status
	}{
		{"absent", "", Fail},
		{"present", "some.jwt.token", Pass},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			raw.NvidiaPayload = tc.payload
			assertSingleFactor(t, evalNvidiaPayloadPresent(&ReportInput{Raw: raw}), tc.want)
		})
	}
}

func TestEvalNvidiaSignature(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", Arch: "HOPPER", GPUCount: 8, Nonce: nonce.Hex(), SignaturesVerified: true}
		f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw, Nvidia: nv}), Pass)
		if !strings.Contains(f.Detail, "HOPPER") || !strings.Contains(f.Detail, "8 GPU") {
			t.Errorf("detail should mention HOPPER and 8 GPU: %s", f.Detail)
		}
	})

	t.Run("fail_sig_err", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", SignatureErr: errors.New("bad cert chain")}
		f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw, Nvidia: nv}), Fail)
		if !strings.Contains(f.Detail, "bad cert chain") {
			t.Errorf("detail should mention error: %s", f.Detail)
		}
	})

	t.Run("skip_no_payload", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw}), Skip)
	})
}

func TestEvalNvidiaClaims(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", Arch: "HOPPER", GPUCount: 4, Nonce: nonce.Hex(), SignaturesVerified: true}
		f := assertSingleFactor(t, evalNvidiaClaims(&ReportInput{Raw: raw, Nvidia: nv}), Pass)
		if !strings.Contains(f.Detail, "arch reported: HOPPER") {
			t.Errorf("detail should mention arch reported: HOPPER: %s", f.Detail)
		}
	})

	t.Run("fail_claims_err", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", ClaimsErr: errors.New("invalid arch")}
		assertSingleFactor(t, evalNvidiaClaims(&ReportInput{Raw: raw, Nvidia: nv}), Fail)
	})
}

func TestEvalNvidiaClientNonceBound(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", GPUCount: 8, Nonce: nonce.Hex(), SignaturesVerified: true}
		f := assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Pass)
		if !strings.Contains(f.Detail, "8 GPU") {
			t.Errorf("detail should mention 8 GPU: %s", f.Detail)
		}
	})

	t.Run("mismatch", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", Nonce: "wrong-nonce", SignaturesVerified: true}
		assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Fail)
	})

	t.Run("skip_no_payload", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nil}), Skip)
	})

	t.Run("skip_empty_nonce", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", Nonce: "", SignaturesVerified: true}
		assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Skip)
	})

	// A result whose signatures are not marked verified proves no nonce
	// binding, even with a matching nonce and no signature error.
	t.Run("fail_signatures_not_verified", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "EAT", GPUCount: 1, Nonce: nonce.Hex()}
		assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Fail)
	})

	// Evidence that did not verify proves no nonce binding, also when it
	// states the client nonce.
	t.Run("fail_unverified_evidence", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.GPUEvidence = []GPUEvidence{{Arch: "HOPPER"}}
		nv := &NvidiaVerifyResult{Format: "SPDM", GPUCount: 1, Nonce: nonce.Hex(), SignatureErr: errors.New("requester nonce mismatch")}
		assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Fail)
	})

	t.Run("pass_spdm", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.GPUEvidence = []GPUEvidence{{Arch: "HOPPER"}}
		nv := &NvidiaVerifyResult{Format: "SPDM", GPUCount: 8, Nonce: nonce.Hex(), SignaturesVerified: true}
		f := assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Pass)
		if want := "SPDM evidence of 8 GPUs"; !strings.Contains(f.Detail, want) {
			t.Errorf("detail = %q, want %q", f.Detail, want)
		}
	})

	t.Run("pass_non_eat_format", func(t *testing.T) {
		// Cover nvidiaClientNonceDetail default branch (non-EAT format).
		raw := buildMinimalRaw(nonce, sigKey)
		raw.NvidiaPayload = `{"evidence_list":[]}`
		nv := &NvidiaVerifyResult{Format: "NRAS", Nonce: nonce.Hex(), SignaturesVerified: true}
		f := assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nv}), Pass)
		if !strings.Contains(f.Detail, "NVIDIA nonce matches") {
			t.Errorf("detail = %q, want NVIDIA nonce matches", f.Detail)
		}
	})
}

func TestEvalNvidiaNRASVerified(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name       string
		payload    string
		nras       *NvidiaVerifyResult
		want       Status
		wantDetail string
	}{
		{
			"pass",
			`{"evidence_list":[]}`,
			&NvidiaVerifyResult{Format: "JWT", OverallResult: true},
			Pass, "true",
		},
		{
			"fail_not_success",
			`{"evidence_list":[]}`,
			&NvidiaVerifyResult{Format: "JWT", OverallResult: false},
			Fail, "",
		},
		{
			"skip_offline",
			`{"evidence_list":[]}`,
			nil,
			Skip, "offline",
		},
		{
			"skip_no_eat",
			"eyJhbGciOi...",
			nil,
			Skip, "no EAT",
		},
		{
			"fail_sig_err",
			`{"evidence_list":[]}`,
			&NvidiaVerifyResult{Format: "JWT", SignatureErr: errors.New("bad sig")},
			Fail, "",
		},
		{
			"fail_claims_err",
			`{"evidence_list":[]}`,
			&NvidiaVerifyResult{Format: "JWT", ClaimsErr: errors.New("bad claims")},
			Fail, "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			raw.NvidiaPayload = tc.payload
			f := assertSingleFactor(t, evalNvidiaNRASVerified(&ReportInput{
				Raw: raw, Nonce: nonce, NvidiaNRAS: tc.nras,
			}), tc.want)
			if tc.wantDetail != "" && !strings.Contains(f.Detail, tc.wantDetail) {
				t.Errorf("detail %q should contain %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestEvalE2EECapable(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name string
		key  string
		want Status
	}{
		{"pass_valid_key", sigKey, Pass},
		{"fail_empty", "", Fail},
		{"fail_malformed", strings.Repeat("0", 130), Fail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, tc.key)
			assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), tc.want)
		})
	}
}

func TestEvalE2EECapable_Secp256k1WithAlgo(t *testing.T) {
	// secp256k1 key with non-empty SigningAlgo — exercises the SigningAlgo annotation branch.
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.SigningAlgo = "secp256k1"
	f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Pass)
	if !strings.Contains(f.Detail, "secp256k1") {
		t.Errorf("detail %q should contain algo name", f.Detail)
	}
}

func TestEvalTLSKeyBinding(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name       string
		fp         string
		key        string
		want       Status
		wantDetail string
	}{
		{"pass_with_fingerprint", "aabbccddee112233445566778899aabb", sigKey, Pass, "aabbccddee112233"},
		{"skip_e2ee", "", sigKey, Skip, ""},
		{"fail_neither", "", "", Fail, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, tc.key)
			raw.TLSFingerprint = tc.fp
			f := assertSingleFactor(t, evalTLSKeyBinding(&ReportInput{Raw: raw}), tc.want)
			if tc.wantDetail != "" && !strings.Contains(f.Detail, tc.wantDetail) {
				t.Errorf("detail %q should contain %q", f.Detail, tc.wantDetail)
			}
		})
	}
}

func TestEvalTLSKeyBinding_ProviderUsesTLSBinding(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("fail_when_provider_declares_binding_but_no_fingerprint", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.TLSFingerprint = ""
		f := assertSingleFactor(t, evalTLSKeyBinding(&ReportInput{
			Raw:                    raw,
			ProviderUsesTLSBinding: true,
		}), Fail)
		if !strings.Contains(f.Detail, "declares TLS binding") {
			t.Errorf("detail %q should mention TLS binding declaration", f.Detail)
		}
	})

	t.Run("skip_when_provider_does_not_declare_binding", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.TLSFingerprint = ""
		assertSingleFactor(t, evalTLSKeyBinding(&ReportInput{
			Raw:                    raw,
			ProviderUsesTLSBinding: false,
		}), Skip)
	})

	t.Run("pass_when_provider_declares_binding_and_has_fingerprint", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.TLSFingerprint = "aabbccddee112233445566778899aabb"
		raw.TransportTLSFingerprint = strings.Repeat("ab", 32)
		raw.TransportTLSAuthority = "example.com"
		assertSingleFactor(t, evalTLSKeyBinding(&ReportInput{
			Raw:                    raw,
			ProviderUsesTLSBinding: true,
		}), Pass)
	})
}

func TestEvalCPUGPUChain(t *testing.T) {
	assertSingleFactor(t, evalCPUGPUChain(&ReportInput{Raw: &RawAttestation{}}), Fail)
}

func TestEvalMeasuredModelWeights(t *testing.T) {
	assertSingleFactor(t, evalMeasuredModelWeights(&ReportInput{Raw: &RawAttestation{}}), Fail)
}

func TestEvalComposeBinding_ChutesFormat(t *testing.T) {
	// Chutes-specific detail removed — handled by applicability layer.
	// Evaluator now returns generic message for absent compose data.
	raw := &RawAttestation{BackendFormat: FormatChutes}
	assertSingleFactor(t, evalComposeBinding(&ReportInput{Raw: raw, Compose: nil}), Skip)
}

func TestEvalComposeBinding(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	tests := []struct {
		name    string
		compose *ComposeBindingResult
		want    Status
	}{
		{"pass", &ComposeBindingResult{Checked: true}, Pass},
		{"fail_err", &ComposeBindingResult{Checked: true, Err: errors.New("hash mismatch")}, Fail},
		{"skip_nil", nil, Skip},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildMinimalRaw(nonce, sigKey)
			assertSingleFactor(t, evalComposeBinding(&ReportInput{
				Raw: raw, Compose: tc.compose,
			}), tc.want)
		})
	}
}

func TestEvalSigstoreVerification(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass_all_ok", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		sig := []SigstoreResult{
			{Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234", OK: true, Status: 200},
			{Digest: "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff", OK: true, Status: 200},
		}
		assertSingleFactor(t, evalSigstoreVerification(&ReportInput{
			Provider: "neardirect", Raw: raw, Sigstore: sig,
		}), Pass)
	})

	t.Run("fail_not_found", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		sig := []SigstoreResult{
			{Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234", OK: true, Status: 200},
			{Digest: "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff", OK: false, Status: 404},
		}
		assertSingleFactor(t, evalSigstoreVerification(&ReportInput{
			Provider: "neardirect", Raw: raw, Sigstore: sig,
		}), Fail)
	})

	t.Run("fail_unknown_non_rekor", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		unknownDigest := "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff"
		sig := []SigstoreResult{{Digest: unknownDigest, OK: false, Status: 404}}
		assertSingleFactor(t, evalSigstoreVerification(&ReportInput{
			Provider:  "neardirect",
			Raw:       raw,
			Sigstore:  sig,
			Inventory: testInventory(map[string]string{unknownDigest: "attacker/evil-image"}),
		}), Fail)
	})

	t.Run("skip_no_digests", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		assertSingleFactor(t, evalSigstoreVerification(&ReportInput{
			Provider: "neardirect", Raw: raw,
		}), Skip)
	})
}

func TestEvalSigstoreVerification_ChutesFormat(t *testing.T) {
	// Chutes-specific detail removed — handled by applicability layer.
	raw := &RawAttestation{BackendFormat: FormatChutes}
	assertSingleFactor(t, evalSigstoreVerification(&ReportInput{Raw: raw}), Skip)
}

func TestEvalSigstoreVerification_FailWithErr(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	sig := []SigstoreResult{
		{Digest: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234", OK: false, Err: errors.New("connection refused")},
	}
	f := assertSingleFactor(t, evalSigstoreVerification(&ReportInput{
		Provider: "neardirect", Raw: raw, Sigstore: sig,
	}), Fail)
	if !strings.Contains(f.Detail, "connection refused") {
		t.Errorf("detail %q should contain error message", f.Detail)
	}
}

func TestEvalEventLogIntegrity(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)

	t.Run("pass_replay_matches_quote", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, sigKey)
		raw.EventLog = []EventLogEntry{{IMR: 0, Digest: strings.Repeat("ab", 48)}}

		replayed, err := ReplayEventLog(raw.EventLog)
		if err != nil {
			t.Fatalf("ReplayEventLog: %v", err)
		}

		tdx := &TDXVerifyResult{RTMRs: replayed}
		// Policy mismatch is irrelevant — event_log_integrity only checks replay consistency.
		assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{
			Raw:   raw,
			Nonce: nonce,
			TDX:   tdx,
			Policy: MeasurementPolicy{
				RTMRAllow: [4]map[string]struct{}{
					{strings.Repeat("00", 48): {}},
					nil,
					nil,
					nil,
				},
			},
		}), Pass)
	})
}

// ---------------------------------------------------------------------------
// ProvenanceType.String test
// ---------------------------------------------------------------------------

func TestProvenanceTypeString(t *testing.T) {
	tests := []struct {
		p    ProvenanceType
		want string
	}{
		{FulcioSigned, "fulcio-signed"},
		{SigstorePresent, "sigstore-present"},
		{ComposeBindingOnly, "compose-binding-only"},
		{ProvenanceType(99), "unknown"},
	}
	for _, tc := range tests {
		if got := tc.p.String(); got != tc.want {
			t.Errorf("ProvenanceType(%d).String() = %q, want %q", tc.p, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// Tier 3 always-fail factors via BuildReport (basic check)
// ---------------------------------------------------------------------------

func TestBuildReportTier3AlwaysFail(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{Provider: "venice", Model: "m", Raw: raw, Nonce: nonce, AllowFail: DefaultAllowFail})

	for _, name := range []string{"cpu_gpu_chain", "measured_model_weights", "build_transparency_log"} {
		f := findFactor(t, report, name)
		if f.Status != Fail {
			t.Errorf("Tier 3 factor %q: got %s, want FAIL", name, f.Status)
		}
		if f.Detail == "" {
			t.Errorf("Tier 3 factor %q: Detail is empty", name)
		}
	}

	// tls_key_binding skips when SigningKey is present (E2EE replaces TLS binding).
	tlsF := findFactor(t, report, "tls_key_binding")
	if tlsF.Status != Skip {
		t.Errorf("tls_key_binding with SigningKey (E2EE): got %s, want Skip", tlsF.Status)
	}

	// cpu_id_registry should Fail when no pocResult, no PPID, no DeviceID.
	f := findFactor(t, report, "cpu_id_registry")
	if f.Status != Fail {
		t.Errorf("cpu_id_registry without PoC or PPID: got %s, want FAIL", f.Status)
	}
}

// ---------------------------------------------------------------------------
// Status string test
// ---------------------------------------------------------------------------

func TestStatusString(t *testing.T) {
	tests := []struct {
		status Status
		want   string
	}{
		{Pass, "PASS"},
		{Fail, "FAIL"},
		{Skip, "SKIP"},
		{Status(99), "UNKNOWN"},
	}
	for _, tc := range tests {
		if got := tc.status.String(); got != tc.want {
			t.Errorf("Status(%d).String(): got %q, want %q", tc.status, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// NVIDIA detail formatter tests
// ---------------------------------------------------------------------------

func TestNvidiaSignatureDetail(t *testing.T) {
	tests := []struct {
		name   string
		result *NvidiaVerifyResult
		want   string
	}{
		{
			"EAT format",
			&NvidiaVerifyResult{Format: "EAT", GPUCount: 8, Arch: "HOPPER"},
			"EAT: 8 GPU cert chains and SPDM ECDSA P-384 signatures verified (arch: HOPPER)",
		},
		{
			"SPDM format",
			&NvidiaVerifyResult{Format: "SPDM", GPUCount: 8, Arch: "BLACKWELL"},
			"SPDM: 8 GPU cert chains and ECDSA P-384 signatures verified (arch: BLACKWELL)",
		},
		{
			"unknown format",
			&NvidiaVerifyResult{Format: "UNKNOWN"},
			"signature valid",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := nvidiaSignatureDetail(tc.result)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNvidiaClaimsDetail(t *testing.T) {
	tests := []struct {
		name   string
		result *NvidiaVerifyResult
		want   string
	}{
		{
			"EAT format",
			&NvidiaVerifyResult{Format: "EAT", Arch: "HOPPER", GPUCount: 4},
			"EAT: top-level nonce matches the client nonce (arch reported: HOPPER, 4 GPUs)",
		},
		{
			"unknown format",
			&NvidiaVerifyResult{Format: "UNKNOWN"},
			"claims valid",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := nvidiaClaimsDetail(tc.result)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// buildMetadata tests
// ---------------------------------------------------------------------------

func TestBuildMetadata_AllFields(t *testing.T) {
	raw := &RawAttestation{
		TEEHardware:     "intel-tdx",
		UpstreamModel:   "Qwen/Qwen3.5-122B",
		AppName:         "dstack-nvidia-0.5.5",
		ComposeHash:     "242a6272abcdef0123456789",
		OSImageHash:     "9b69bb16aabbccddaabbccdd",
		DeviceID:        "aa781567bbccddee",
		NonceSource:     "client",
		CandidatesAvail: 6,
		CandidatesEval:  1,
		EventLogCount:   30,
	}
	m := buildMetadata(&ReportInput{Raw: raw})

	wantKeys := map[string]string{
		"hardware":     "intel-tdx",
		"upstream":     "Qwen/Qwen3.5-122B",
		"app":          "dstack-nvidia-0.5.5",
		"compose_hash": "242a6272abcdef0123456789",
		"os_image":     "9b69bb16aabbccddaabbccdd",
		"device":       "aa781567bbccddee",
		"nonce_source": "client",
		"candidates":   "1/6 evaluated",
		"event_log":    "30 entries",
	}
	for key, want := range wantKeys {
		got, ok := m[key]
		if !ok {
			t.Errorf("missing key %q", key)
			continue
		}
		if got != want {
			t.Errorf("m[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestBuildMetadata_EmptyRaw(t *testing.T) {
	raw := &RawAttestation{}
	m := buildMetadata(&ReportInput{Raw: raw})
	if m != nil {
		t.Errorf("buildMetadata with empty raw: got %v, want nil", m)
	}
}

func TestBuildMetadata_WithPPID(t *testing.T) {
	raw := &RawAttestation{
		TEEHardware: "intel-tdx",
	}
	tdxResult := &TDXVerifyResult{
		PPID: "abcdef1234567890",
	}
	m := buildMetadata(&ReportInput{Raw: raw, TDX: tdxResult})

	ppid, ok := m["ppid"]
	if !ok {
		t.Fatal("ppid not in metadata")
	}
	if ppid != "abcdef1234567890" {
		t.Errorf("ppid = %q, want %q", ppid, "abcdef1234567890")
	}
}

// ---------------------------------------------------------------------------
// Feature A: ReportDataBindingPassed
// ---------------------------------------------------------------------------

func TestReportDataBindingPassed(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		r := &VerificationReport{Factors: []FactorResult{
			{Name: "tee_reportdata_binding", Status: Pass},
		}}
		if !r.ReportDataBindingPassed() {
			t.Error("expected true")
		}
	})
	t.Run("fail", func(t *testing.T) {
		r := &VerificationReport{Factors: []FactorResult{
			{Name: "tee_reportdata_binding", Status: Fail},
		}}
		if r.ReportDataBindingPassed() {
			t.Error("expected false")
		}
	})
	t.Run("absent", func(t *testing.T) {
		r := &VerificationReport{Factors: []FactorResult{
			{Name: "some_other_factor", Status: Pass},
		}}
		if r.ReportDataBindingPassed() {
			t.Error("expected false when factor absent")
		}
	})

	// A gateway provider binds the E2EE key in the gateway REPORTDATA, so the
	// core factor never passes and reading it keeps E2EE off forever.
	gatewayOnly := []FactorResult{
		{Name: FactorTEEReportData, Status: Fail},
		{Name: FactorGWReportData, Status: Pass},
	}
	t.Run("gateway declared", func(t *testing.T) {
		r := &VerificationReport{Factors: gatewayOnly, E2EEBindingFactor: FactorGWReportData}
		if !r.ReportDataBindingPassed() {
			t.Error("gateway binding passed but the gate is closed; the provider would serve nothing")
		}
	})
	// Undeclared, the gateway factor must not authorise E2EE: a provider that
	// attests both would accept a gateway binding for the model endpoint's key.
	t.Run("gateway undeclared", func(t *testing.T) {
		r := &VerificationReport{Factors: gatewayOnly}
		if r.ReportDataBindingPassed() {
			t.Error("a gateway binding authorised E2EE for a provider that did not declare it")
		}
	})
}

// ---------------------------------------------------------------------------
// Feature C: Ed25519 support in evalE2EECapable
// ---------------------------------------------------------------------------

// validEd25519Key generates a fresh ed25519 public key as 64-char hex.
func validEd25519Key(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return hex.EncodeToString(pub)
}

func TestEvalE2EECapable_Ed25519(t *testing.T) {
	nonce := NewNonce()

	t.Run("valid_ed25519_64hex", func(t *testing.T) {
		key := validEd25519Key(t)
		raw := buildMinimalRaw(nonce, key)
		f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Pass)
		if !strings.Contains(f.Detail, "ed25519") {
			t.Errorf("detail should mention ed25519: %s", f.Detail)
		}
	})

	t.Run("valid_ed25519_with_algo", func(t *testing.T) {
		key := validEd25519Key(t)
		raw := buildMinimalRaw(nonce, key)
		raw.SigningAlgo = "ed25519"
		f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Pass)
		if !strings.Contains(f.Detail, "ed25519") {
			t.Errorf("detail should mention ed25519: %s", f.Detail)
		}
	})

	t.Run("invalid_hex_64chars", func(t *testing.T) {
		// 64 chars but not valid hex
		raw := buildMinimalRaw(nonce, strings.Repeat("zz", 32))
		assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Fail)
	})

	t.Run("wrong_length_63chars", func(t *testing.T) {
		// 63 hex chars — wrong length for Ed25519 (needs exactly 64)
		raw := buildMinimalRaw(nonce, strings.Repeat("aa", 31)+"a")
		// 63 chars goes to secp256k1 path (default), which also fails.
		assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Fail)
	})
}

func TestEvalE2EECapable_MLKEM768(t *testing.T) {
	nonce := NewNonce()

	t.Run("valid_1184_bytes", func(t *testing.T) {
		key := base64.StdEncoding.EncodeToString(make([]byte, 1184))
		raw := buildMinimalRaw(nonce, key)
		raw.SigningAlgo = "ml-kem-768"
		f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Pass)
		t.Logf("detail: %s", f.Detail)
		if !strings.Contains(f.Detail, "ML-KEM-768") {
			t.Errorf("detail should mention ML-KEM-768: %s", f.Detail)
		}
	})

	t.Run("wrong_size", func(t *testing.T) {
		key := base64.StdEncoding.EncodeToString(make([]byte, 1000))
		raw := buildMinimalRaw(nonce, key)
		raw.SigningAlgo = "ml-kem-768"
		f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Fail)
		t.Logf("detail: %s", f.Detail)
		if !strings.Contains(f.Detail, "wrong size") {
			t.Errorf("detail should mention wrong size: %s", f.Detail)
		}
	})

	t.Run("invalid_base64", func(t *testing.T) {
		raw := buildMinimalRaw(nonce, "!!!not-valid-base64!!!")
		raw.SigningAlgo = "ml-kem-768"
		f := assertSingleFactor(t, evalE2EECapable(&ReportInput{Raw: raw}), Fail)
		t.Logf("detail: %s", f.Detail)
		if !strings.Contains(f.Detail, "base64") {
			t.Errorf("detail should mention base64: %s", f.Detail)
		}
	})
}

// ---------------------------------------------------------------------------
// e2ee_usable evaluator tests
// ---------------------------------------------------------------------------

func TestEvalE2EEUsable(t *testing.T) {
	t.Run("skip_nil", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
		}), Skip)
		if !strings.Contains(f.Detail, "not configured") {
			t.Errorf("detail should mention not configured: %s", f.Detail)
		}
	})

	t.Run("skip_no_api_key", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				NoAPIKey:  true,
				APIKeyEnv: "VENICE_API_KEY",
			},
		}), Skip)
		if !strings.Contains(f.Detail, "VENICE_API_KEY") {
			t.Errorf("detail should mention env var: %s", f.Detail)
		}
	})

	t.Run("fail_error", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Attempted: true,
				Err:       errors.New("delta.reasoning: expected encrypted but not recognised"),
			},
		}), Fail)
		if !strings.Contains(f.Detail, "reasoning") {
			t.Errorf("detail should contain error: %s", f.Detail)
		}
	})

	t.Run("pass_attempted", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Attempted: true,
				Detail:    "E2EE test inference: 5 chunks received, all content encrypted (v1 ecdsa)",
			},
		}), Pass)
		if !strings.Contains(f.Detail, "5 chunks") {
			t.Errorf("detail should contain chunk count: %s", f.Detail)
		}
	})

	t.Run("skip_offline", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Detail: "offline mode; E2EE usability test skipped",
			},
		}), Skip)
		if !strings.Contains(f.Detail, "offline") {
			t.Errorf("detail should mention offline: %s", f.Detail)
		}
	})

	t.Run("skip_no_api_key_unknown_env", func(t *testing.T) {
		// APIKeyEnv is empty → env falls back to "<unknown>".
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				NoAPIKey:  true,
				APIKeyEnv: "",
			},
		}), Skip)
		if !strings.Contains(f.Detail, "<unknown>") {
			t.Errorf("detail %q should contain '<unknown>'", f.Detail)
		}
	})

	t.Run("pass_attempted_no_detail", func(t *testing.T) {
		// Attempted=true, Detail="" → uses default detail.
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Attempted: true,
				Detail:    "",
			},
		}), Pass)
		if !strings.Contains(f.Detail, "succeeded") {
			t.Errorf("detail %q should contain 'succeeded'", f.Detail)
		}
	})

	t.Run("skip_not_attempted_no_detail", func(t *testing.T) {
		// not Attempted, no err, Detail="" → uses default detail.
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Attempted: false,
				Detail:    "",
			},
		}), Skip)
		if !strings.Contains(f.Detail, "not attempted") {
			t.Errorf("detail %q should contain 'not attempted'", f.Detail)
		}
	})

	t.Run("enforced_no_api_key_promoted_to_fail", func(t *testing.T) {
		// When E2EETest is populated (teep verify path), the factor is
		// NOT deferred. If enforced and Skip (no API key), it gets
		// promoted to Fail — correct fail-closed behavior.
		nonce := NewNonce()
		raw := buildMinimalRaw(nonce, validSigningKey(t))
		report := BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       raw,
			Nonce:     nonce,
			AllowFail: allExcept("e2ee_usable"),
			E2EETest: &E2EETestResult{
				NoAPIKey:  true,
				APIKeyEnv: "VENICE_API_KEY",
			},
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Fail {
			t.Errorf("e2ee_usable should be promoted to Fail (enforced, not deferred), got %s", f.Status)
		}
		if !f.Enforced {
			t.Error("should be marked enforced")
		}
	})
}

func TestEvalE2EEUsable_E2EEConfigured(t *testing.T) {
	t.Run("configured_pending", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw:            &RawAttestation{},
			E2EEConfigured: true,
		}), Skip)
		if !strings.Contains(f.Detail, "pending") {
			t.Errorf("detail should mention pending: %s", f.Detail)
		}
		if strings.Contains(f.Detail, "not configured") {
			t.Error("detail should NOT say 'not configured' when E2EEConfigured is true")
		}
	})

	t.Run("not_configured_no_test", func(t *testing.T) {
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
		}), Skip)
		if !strings.Contains(f.Detail, "not configured") {
			t.Errorf("detail should say not configured: %s", f.Detail)
		}
	})

	t.Run("e2ee_test_takes_precedence", func(t *testing.T) {
		// When E2EETest is non-nil, E2EEConfigured is irrelevant.
		f := assertSingleFactor(t, evalE2EEUsable(&ReportInput{
			Raw:            &RawAttestation{},
			E2EEConfigured: true,
			E2EETest: &E2EETestResult{
				Attempted: true,
				Detail:    "E2EE test passed",
			},
		}), Pass)
		if !strings.Contains(f.Detail, "E2EE test passed") {
			t.Errorf("detail should come from E2EETest: %s", f.Detail)
		}
	})
}

func TestMarkE2EEUsable(t *testing.T) {
	t.Run("promotes_skip_to_pass", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass},
				{Name: "e2ee_usable", Status: Skip, Detail: "E2EE configured; pending live test"},
			},
			Passed:  1,
			Skipped: 1,
		}
		report.MarkE2EEUsable("roundtrip succeeded")
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Pass {
			t.Errorf("status = %s, want Pass", f.Status)
		}
		if f.Detail != "roundtrip succeeded" {
			t.Errorf("detail = %q, want %q", f.Detail, "roundtrip succeeded")
		}
		if report.Passed != 2 {
			t.Errorf("Passed = %d, want 2", report.Passed)
		}
		if report.Skipped != 0 {
			t.Errorf("Skipped = %d, want 0", report.Skipped)
		}
	})

	t.Run("noop_already_pass", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "e2ee_usable", Status: Pass, Detail: "original"},
			},
			Passed:  1,
			Skipped: 0,
		}
		report.MarkE2EEUsable("second call")
		f := findFactor(t, report, "e2ee_usable")
		if f.Detail != "original" {
			t.Errorf("detail should not change for already-Pass factor: %s", f.Detail)
		}
		if report.Passed != 1 {
			t.Errorf("Passed should stay 1, got %d", report.Passed)
		}
	})

	t.Run("noop_missing_factor", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass},
			},
			Passed: 1,
		}
		// Should not panic when factor is absent.
		report.MarkE2EEUsable("roundtrip succeeded")
		if report.Passed != 1 {
			t.Errorf("Passed should remain 1, got %d", report.Passed)
		}
	})

	t.Run("skipped_zero_no_underflow", func(t *testing.T) {
		// If Skipped is already 0 (out-of-sync counters), MarkE2EEUsable
		// must not underflow to a negative value.
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "e2ee_usable", Status: Skip, Detail: "pending"},
			},
			Passed:  0,
			Skipped: 0, // desynced: factor is Skip but counter is 0
		}
		report.MarkE2EEUsable("roundtrip succeeded")
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Pass {
			t.Errorf("status = %s, want Pass", f.Status)
		}
		if report.Passed != 1 {
			t.Errorf("Passed = %d, want 1", report.Passed)
		}
		if report.Skipped != 0 {
			t.Errorf("Skipped = %d, want 0 (should not underflow)", report.Skipped)
		}
	})
}

// ---------------------------------------------------------------------------
// Feature D: DSSE signature verification
// ---------------------------------------------------------------------------

func TestVerifyFulcioEntry_DSSE(t *testing.T) {
	img := &ImageProvenance{
		Repo:        "example/app",
		Provenance:  FulcioSigned,
		OIDCIssuer:  "https://token.actions.githubusercontent.com",
		SourceRepos: []string{"example/app"},
	}
	goodEntry := &RekorProvenance{
		HasCert:       true,
		OIDCIssuer:    "https://token.actions.githubusercontent.com",
		SourceRepo:    "example/app",
		SourceRepoURL: "https://github.com/example/app",
	}

	t.Run("sig_err_fails", func(t *testing.T) {
		r := *goodEntry
		r.SignatureErr = errors.New("DSSE verification failed")
		detail, failed := verifyFulcioEntry(&r, img, "example/app")
		if !failed {
			t.Fatal("expected failure")
		}
		if !strings.Contains(detail, "DSSE") {
			t.Errorf("detail should mention DSSE: %s", detail)
		}
	})

	t.Run("sig_err_skipped_with_nodsse", func(t *testing.T) {
		imgNoDSSE := *img
		imgNoDSSE.NoDSSE = true
		r := *goodEntry
		r.SignatureErr = errors.New("DSSE verification failed")
		_, failed := verifyFulcioEntry(&r, &imgNoDSSE, "example/app")
		if failed {
			t.Fatal("NoDSSE should skip DSSE check")
		}
	})

	t.Run("no_sig_err_passes", func(t *testing.T) {
		_, failed := verifyFulcioEntry(goodEntry, img, "example/app")
		if failed {
			t.Fatal("expected pass")
		}
	})
}

// ---------------------------------------------------------------------------
// Feature E: Enforced event log → Fail
// ---------------------------------------------------------------------------

func TestEvalEventLogIntegrity_EmptySkips(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	// No event log entries — evaluator always returns Skip (enforcement is BuildReport's job).
	assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{Raw: raw, Nonce: nonce}), Skip)
}

func TestEvalGatewayEventLogIntegrity_EmptySkips(t *testing.T) {
	// No gateway event log entries — evaluator always returns Skip.
	assertSingleFactor(t, evalGatewayEventLogIntegrity(&ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
	}), Skip)
}

// --------------------------------------------------------------------------
// formatBuildTransparencyResult branches
// --------------------------------------------------------------------------

func TestFormatBuildTransparencyResult_Default(t *testing.T) {
	f := formatBuildTransparencyResult(nil, 0, 0, 0, 0, 0, "")
	if f.Status != Skip {
		t.Errorf("status = %v, want Skip", f.Status)
	}
}

func TestFormatBuildTransparencyResult_NoPolicyFulcio(t *testing.T) {
	f := formatBuildTransparencyResult(nil, 2, 0, 0, 0, 3, "detail")
	if f.Status != Pass {
		t.Errorf("status = %v, want Pass", f.Status)
	}
	if !strings.Contains(f.Detail, "2/3") {
		t.Errorf("detail = %q, want 2/3 fraction", f.Detail)
	}
}

func TestFormatBuildTransparencyResult_PolicyFulcioOnly(t *testing.T) {
	scPolicy := &SupplyChainPolicy{}
	f := formatBuildTransparencyResult(scPolicy, 2, 0, 0, 0, 2, "detail")
	if f.Status != Pass {
		t.Errorf("status = %v, want Pass", f.Status)
	}
	if !strings.Contains(f.Detail, "Fulcio") {
		t.Errorf("detail = %q, want mention of Fulcio", f.Detail)
	}
}

func TestFormatBuildTransparencyResult_PolicySigstoreOnly(t *testing.T) {
	scPolicy := &SupplyChainPolicy{}
	f := formatBuildTransparencyResult(scPolicy, 0, 1, 0, 0, 1, "detail")
	if f.Status != Pass {
		t.Errorf("status = %v, want Pass", f.Status)
	}
	if !strings.Contains(f.Detail, "Sigstore") {
		t.Errorf("detail = %q, want mention of Sigstore", f.Detail)
	}
}

func TestFormatBuildTransparencyResult_PolicyBothFulcioAndSigstore(t *testing.T) {
	scPolicy := &SupplyChainPolicy{}
	f := formatBuildTransparencyResult(scPolicy, 2, 1, 0, 0, 3, "detail")
	if f.Status != Pass {
		t.Errorf("status = %v, want Pass", f.Status)
	}
	if !strings.Contains(f.Detail, "Fulcio") || !strings.Contains(f.Detail, "Sigstore") {
		t.Errorf("detail = %q, want mention of both Fulcio and Sigstore", f.Detail)
	}
}

func TestFormatBuildTransparencyResult_LogVerify(t *testing.T) {
	// When setVerified > 0, logVerify is appended to the detail.
	f := formatBuildTransparencyResult(nil, 2, 0, 2, 2, 3, "detail")
	if !strings.Contains(f.Detail, "SET") {
		t.Errorf("detail = %q, want log integrity info", f.Detail)
	}
}

// --------------------------------------------------------------------------
// evalCPUIDRegistry missing branches
// --------------------------------------------------------------------------

func TestEvalCPUIDRegistry_Registered(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		PoC: &PoCResult{Registered: true, Label: "test-machine"},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Pass)
}

func TestEvalCPUIDRegistry_EscapesAndBoundsLabel(t *testing.T) {
	label := "x\x1b[2Kfake line\ny" + strings.Repeat("z", 200)
	for _, tc := range []struct {
		name   string
		result []FactorResult
	}{
		{
			name: "model",
			result: evalCPUIDRegistry(&ReportInput{
				Raw: &RawAttestation{},
				PoC: &PoCResult{Registered: true, Label: label},
			}),
		},
		{
			name: "gateway",
			result: evalGatewayCPUIDRegistry(&ReportInput{
				Raw:        &RawAttestation{},
				GatewayPoC: &PoCResult{Registered: true, Label: label},
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := assertSingleFactor(t, tc.result, Pass)
			if strings.ContainsAny(f.Detail, "\n\x1b") {
				t.Errorf("detail leaked raw control characters: %q", f.Detail)
			}
			if strings.Contains(f.Detail, strings.Repeat("z", 150)) {
				t.Errorf("detail did not bound oversized label: %q", f.Detail)
			}
			if !strings.Contains(f.Detail, `\x1b[2Kfake line\ny`) {
				t.Errorf("detail should quote label control characters, got: %q", f.Detail)
			}
		})
	}
}

func TestEvalCPUIDRegistry_PoCErr(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		PoC: &PoCResult{Registered: false, Err: errors.New("network timeout")},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Skip)
}

func TestEvalCPUIDRegistry_NotRegistered(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		PoC: &PoCResult{Registered: false},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Fail)
}

func TestEvalCPUIDRegistry_NoPoCWithPPID(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		TDX: &TDXVerifyResult{PPID: "deadbeef12345678"},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Skip)
}

func TestEvalCPUIDRegistry_DeviceIDShort(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{DeviceID: "dev1234"},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Skip)
}

func TestEvalCPUIDRegistry_DeviceIDLong(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{DeviceID: "device-id-that-is-longer-than-eight"},
	}
	assertSingleFactor(t, evalCPUIDRegistry(in), Skip)
}

func TestEvalCPUIDRegistry_Fallthrough(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}}
	assertSingleFactor(t, evalCPUIDRegistry(in), Fail)
}

// --------------------------------------------------------------------------
// evalEventLogIntegrity missing branches
// --------------------------------------------------------------------------

func TestEvalEventLogIntegrity_ChutesSkip(t *testing.T) {
	// Chutes-specific check removed — handled by applicability layer.
	// Without event log entries, evaluator returns generic Skip.
	raw := &RawAttestation{BackendFormat: FormatChutes}
	assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{Raw: raw}), Skip)
}

func TestEvalEventLogIntegrity_ParseErr(t *testing.T) {
	digest := strings.Repeat("aa", 48)
	raw := &RawAttestation{EventLog: []EventLogEntry{{IMR: 0, Digest: digest}}}
	tdx := &TDXVerifyResult{ParseErr: errors.New("bad quote")}
	assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{Raw: raw, TDX: tdx}), Skip)
}

func TestEvalEventLogIntegrity_RTMRMismatch(t *testing.T) {
	digest := strings.Repeat("bb", 48)
	raw := &RawAttestation{EventLog: []EventLogEntry{{IMR: 0, Digest: digest}}}
	tdx := &TDXVerifyResult{} // RTMRs all zero — won't match replayed value
	assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{Raw: raw, TDX: tdx}), Fail)
}

func TestEvalEventLogIntegrity_ReplayError(t *testing.T) {
	// IMR index 4 is out of range [0,3] — ReplayEventLog returns an error.
	raw := &RawAttestation{EventLog: []EventLogEntry{{IMR: 4, Digest: strings.Repeat("aa", 48)}}}
	tdx := &TDXVerifyResult{} // ParseErr == nil
	f := assertSingleFactor(t, evalEventLogIntegrity(&ReportInput{Raw: raw, TDX: tdx}), Fail)
	if !strings.Contains(f.Detail, "replay failed") {
		t.Errorf("detail %q should mention 'replay failed'", f.Detail)
	}
}

func TestBuildReport_EnforcedPromotion(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)

	t.Run("skip_promoted_to_fail", func(t *testing.T) {
		report := BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       raw,
			Nonce:     nonce,
			AllowFail: allExcept("event_log_integrity"),
		})
		f := findFactor(t, report, "event_log_integrity")
		if f.Status != Fail {
			t.Errorf("event_log_integrity: got %s, want Fail (enforced promotion)", f.Status)
		}
		if !f.Enforced {
			t.Error("event_log_integrity: Enforced flag should be true")
		}
		if !strings.Contains(f.Detail, "enforced") {
			t.Errorf("detail should mention enforced: %s", f.Detail)
		}
	})

	t.Run("skip_unchanged_without_enforcement", func(t *testing.T) {
		report := BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       raw,
			Nonce:     nonce,
			AllowFail: KnownFactors,
		})
		f := findFactor(t, report, "event_log_integrity")
		if f.Status != Skip {
			t.Errorf("event_log_integrity: got %s, want Skip (not enforced)", f.Status)
		}
	})
}

// ---------------------------------------------------------------------------
// Gateway factor count test (Features B/F/G)
// ---------------------------------------------------------------------------

func TestBuildReportGatewayFactorCount(t *testing.T) {
	nonce := NewNonce()
	gatewayNonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{
		Provider:        "nearcloud",
		Model:           "test-model",
		Raw:             raw,
		Nonce:           nonce,
		AllowFail:       DefaultAllowFail,
		GatewayTDX:      &TDXVerifyResult{TeeTCBSVN: make([]byte, 16)},
		GatewayNonceHex: gatewayNonce.Hex(),
		GatewayNonce:    gatewayNonce,
	})

	// Base 46 + 15 gateway factors = 61
	// Gateway factors: gateway_nonce_match, gateway_tee_quote_present,
	// gateway_tee_quote_structure, gateway_tee_cert_chain, gateway_tee_quote_signature,
	// gateway_tee_debug_disabled, gateway_tee_measurement, gateway_tee_hardware_config,
	// gateway_tee_boot_config, gateway_tee_reportdata_binding,
	// gateway_compose_binding, gateway_cpu_id_registry, gateway_event_log_integrity,
	// gateway_tee_tcb_current, gateway_tee_tcb_not_revoked
	if len(report.Factors) != 61 {
		t.Errorf("factor count with gateway: got %d, want 61", len(report.Factors))
		for _, f := range report.Factors {
			t.Logf("  [%s] %s: %s", f.Status, f.Name, f.Detail)
		}
	}
}

// ---------------------------------------------------------------------------
// Clone
// ---------------------------------------------------------------------------

func TestClone(t *testing.T) {
	t.Run("deep_copies_factors", func(t *testing.T) {
		orig := &VerificationReport{
			Factors: []FactorResult{
				{Name: "a", Status: Pass, Detail: "ok"},
				{Name: "b", Status: Fail, Detail: "bad"},
			},
			Passed: 1, Failed: 1,
		}
		cloned := orig.Clone()
		// Mutate clone; original must be unchanged.
		cloned.Factors[0].Status = Fail
		cloned.Factors[0].Detail = "mutated"
		if orig.Factors[0].Status != Pass {
			t.Error("original factor status was mutated via clone")
		}
		if orig.Factors[0].Detail != "ok" {
			t.Error("original factor detail was mutated via clone")
		}
	})

	t.Run("deep_copies_metadata", func(t *testing.T) {
		orig := &VerificationReport{
			Metadata: map[string]string{"key": "val"},
		}
		cloned := orig.Clone()
		cloned.Metadata["key"] = "changed"
		cloned.Metadata["new"] = "added"
		if orig.Metadata["key"] != "val" {
			t.Error("original metadata was mutated via clone")
		}
		if _, ok := orig.Metadata["new"]; ok {
			t.Error("new key appeared in original metadata after clone mutation")
		}
	})

	t.Run("nil_report", func(t *testing.T) {
		var r *VerificationReport
		if r.Clone() != nil {
			t.Error("Clone of nil report should return nil")
		}
	})

	t.Run("nil_metadata", func(t *testing.T) {
		orig := &VerificationReport{
			Factors: []FactorResult{{Name: "a", Status: Pass}},
			Passed:  1,
		}
		cloned := orig.Clone()
		if cloned.Metadata != nil {
			t.Error("clone of report with nil Metadata should have nil Metadata")
		}
		if cloned.Passed != 1 {
			t.Errorf("Passed = %d, want 1", cloned.Passed)
		}
	})

	t.Run("preserves_scalar_fields", func(t *testing.T) {
		orig := &VerificationReport{
			Provider: "test-provider",
			Model:    "test-model",
			Passed:   3,
			Failed:   1,
			Skipped:  2,
		}
		cloned := orig.Clone()
		if cloned.Provider != orig.Provider || cloned.Model != orig.Model {
			t.Error("scalar fields not preserved")
		}
		if cloned.Passed != 3 || cloned.Failed != 1 || cloned.Skipped != 2 {
			t.Error("counter fields not preserved")
		}
	})
}

// ---------------------------------------------------------------------------
// recomputeCounters
// ---------------------------------------------------------------------------

func TestRecomputeCounters(t *testing.T) {
	t.Run("correct_counts", func(t *testing.T) {
		r := &VerificationReport{
			Factors: []FactorResult{
				{Name: "a", Status: Pass},
				{Name: "b", Status: Pass},
				{Name: "c", Status: Fail, Enforced: true},
				{Name: "d", Status: Skip},
				{Name: "e", Status: Fail, Enforced: false},
				{Name: "e2ee_usable", Status: Skip, Detail: "pending"},
			},
		}
		r.MarkE2EEUsable("roundtrip ok")
		// e2ee_usable promoted: 3 pass, 2 fail, 1 skip
		if r.Passed != 3 {
			t.Errorf("Passed = %d, want 3", r.Passed)
		}
		if r.Failed != 2 {
			t.Errorf("Failed = %d, want 2", r.Failed)
		}
		if r.Skipped != 1 {
			t.Errorf("Skipped = %d, want 1", r.Skipped)
		}
		if r.EnforcedFailed != 1 {
			t.Errorf("EnforcedFailed = %d, want 1", r.EnforcedFailed)
		}
		if r.AllowedFailed != 1 {
			t.Errorf("AllowedFailed = %d, want 1", r.AllowedFailed)
		}
	})

	t.Run("desynced_counters_fixed", func(t *testing.T) {
		// Start with intentionally wrong counters.
		r := &VerificationReport{
			Factors: []FactorResult{
				{Name: "a", Status: Pass},
				{Name: "e2ee_usable", Status: Skip},
			},
			Passed:  99,
			Skipped: 0,
		}
		r.MarkE2EEUsable("promotes skip to pass and recomputes")
		if r.Passed != 2 {
			t.Errorf("Passed = %d, want 2 (recomputed from factors)", r.Passed)
		}
		if r.Skipped != 0 {
			t.Errorf("Skipped = %d, want 0", r.Skipped)
		}
	})
}

// ---------------------------------------------------------------------------
// MarkE2EEFailed
// ---------------------------------------------------------------------------

func TestMarkE2EEFailed(t *testing.T) {
	t.Run("demotes_pass_to_fail", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass},
				{Name: "e2ee_usable", Status: Pass, Detail: "roundtrip succeeded"},
			},
			Passed: 2,
		}
		report.MarkE2EEFailed("E2EE decryption failed: bad ciphertext")
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Fail {
			t.Errorf("status = %s, want Fail", f.Status)
		}
		if f.Detail != "E2EE decryption failed: bad ciphertext" {
			t.Errorf("detail = %q, want error message", f.Detail)
		}
		if report.Passed != 1 {
			t.Errorf("Passed = %d, want 1", report.Passed)
		}
		if report.Failed != 1 {
			t.Errorf("Failed = %d, want 1", report.Failed)
		}
	})

	t.Run("demotes_skip_to_fail", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass},
				{Name: "e2ee_usable", Status: Skip, Detail: "pending"},
			},
			Passed:  1,
			Skipped: 1,
		}
		report.MarkE2EEFailed("decryption failed")
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Fail {
			t.Errorf("status = %s, want Fail", f.Status)
		}
		if report.Skipped != 0 {
			t.Errorf("Skipped = %d, want 0", report.Skipped)
		}
		if report.Failed != 1 {
			t.Errorf("Failed = %d, want 1", report.Failed)
		}
	})

	t.Run("noop_already_fail", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "e2ee_usable", Status: Fail, Detail: "original error"},
			},
			Failed: 1,
		}
		report.MarkE2EEFailed("second failure")
		f := findFactor(t, report, "e2ee_usable")
		if f.Detail != "original error" {
			t.Errorf("detail should not change for already-Fail factor: %s", f.Detail)
		}
	})

	t.Run("noop_missing_factor", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass},
			},
			Passed: 1,
		}
		report.MarkE2EEFailed("decryption failed")
		if report.Passed != 1 {
			t.Errorf("Passed should remain 1, got %d", report.Passed)
		}
	})

	t.Run("enforced_counts_correct", func(t *testing.T) {
		report := &VerificationReport{
			Factors: []FactorResult{
				{Name: "nonce_match", Status: Pass, Enforced: true},
				{Name: "e2ee_usable", Status: Pass, Enforced: true},
			},
			Passed:         2,
			EnforcedFailed: 0,
		}
		report.MarkE2EEFailed("decryption failed")
		if report.EnforcedFailed != 1 {
			t.Errorf("EnforcedFailed = %d, want 1", report.EnforcedFailed)
		}
		if report.Passed != 1 {
			t.Errorf("Passed = %d, want 1", report.Passed)
		}
	})
}

// ---------------------------------------------------------------------------
// Deferred factor mechanism
// ---------------------------------------------------------------------------

func TestEvalE2EEUsable_Deferred(t *testing.T) {
	t.Run("deferred_when_e2ee_configured_no_test", func(t *testing.T) {
		// Proxy path: E2EEConfigured=true, E2EETest=nil → Deferred=true
		results := evalE2EEUsable(&ReportInput{
			Raw:            &RawAttestation{},
			E2EEConfigured: true,
		})
		f := assertSingleFactor(t, results, Skip)
		if !f.Deferred {
			t.Error("Deferred should be true for E2EEConfigured+nil E2EETest (proxy path)")
		}
	})

	t.Run("not_deferred_when_not_configured", func(t *testing.T) {
		// No E2EE configured → not deferred
		results := evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
		})
		f := assertSingleFactor(t, results, Skip)
		if f.Deferred {
			t.Error("Deferred should be false when E2EE is not configured")
		}
	})

	t.Run("not_deferred_when_test_passes", func(t *testing.T) {
		// teep verify path: E2EETest populated → not deferred
		results := evalE2EEUsable(&ReportInput{
			Raw:            &RawAttestation{},
			E2EEConfigured: true,
			E2EETest: &E2EETestResult{
				Attempted: true,
				Detail:    "E2EE test passed",
			},
		})
		f := assertSingleFactor(t, results, Pass)
		if f.Deferred {
			t.Error("Deferred should be false when E2EETest is populated and passes")
		}
	})

	t.Run("not_deferred_when_test_fails", func(t *testing.T) {
		results := evalE2EEUsable(&ReportInput{
			Raw: &RawAttestation{},
			E2EETest: &E2EETestResult{
				Attempted: true,
				Err:       errors.New("test failed"),
			},
		})
		f := assertSingleFactor(t, results, Fail)
		if f.Deferred {
			t.Error("Deferred should be false when E2EETest fails")
		}
	})
}

func TestBuildReport_DeferredSkipNotPromoted(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)

	t.Run("deferred_factor_stays_skip_when_enforced", func(t *testing.T) {
		// e2ee_usable is enforced (not in allow_fail) and deferred (E2EEConfigured=true).
		// It must stay Skip, not be promoted to Fail.
		report := BuildReport(&ReportInput{
			Provider:       "nearcloud",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      allExcept("e2ee_usable"),
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Errorf("e2ee_usable: got %s, want Skip (deferred factor should not be promoted)", f.Status)
		}
		if !f.Enforced {
			t.Error("e2ee_usable should be marked enforced")
		}
		if !f.Deferred {
			t.Error("e2ee_usable should be marked deferred")
		}
		// Report should NOT be blocked by the deferred skip.
		if report.Blocked() {
			t.Error("report should not be blocked when only deferred factors are Skip")
		}
	})

	t.Run("non_deferred_factor_promoted_to_fail", func(t *testing.T) {
		// A non-deferred enforced Skip factor is promoted to Fail.
		report := BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       raw,
			Nonce:     nonce,
			AllowFail: allExcept("event_log_integrity"),
		})
		f := findFactor(t, report, "event_log_integrity")
		if f.Status != Fail {
			t.Errorf("event_log_integrity: got %s, want Fail (non-deferred enforced promotion)", f.Status)
		}
		if f.Deferred {
			t.Error("event_log_integrity should not be deferred")
		}
	})

	t.Run("deferred_not_configured_promoted_to_fail", func(t *testing.T) {
		// e2ee_usable with E2EEConfigured=false is NOT deferred, so it
		// can be promoted to Fail when enforced.
		report := BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       raw,
			Nonce:     nonce,
			AllowFail: allExcept("e2ee_usable"),
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Fail {
			t.Errorf("e2ee_usable (not configured): got %s, want Fail (not deferred, so promoted)", f.Status)
		}
		if f.Deferred {
			t.Error("e2ee_usable should not be deferred when not configured")
		}
	})
}

// TestAllowFailConsistency verifies that e2ee_usable behaves correctly under
// both allow_fail configurations (Venice/NearDirect vs NearCloud/Chutes).
func TestAllowFailConsistency(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)

	t.Run("venice_allow_fail_e2ee", func(t *testing.T) {
		// Venice: e2ee_usable is in DefaultAllowFail → not enforced.
		report := BuildReport(&ReportInput{
			Provider:       "venice",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      DefaultAllowFail,
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Errorf("venice e2ee_usable: got %s, want Skip", f.Status)
		}
		if f.Enforced {
			t.Error("venice: e2ee_usable should NOT be enforced (in DefaultAllowFail)")
		}
	})

	t.Run("nearcloud_enforced_e2ee_stays_skip", func(t *testing.T) {
		// NearCloud: e2ee_usable NOT in NearcloudDefaultAllowFail → enforced.
		// But since E2EEConfigured=true, Deferred=true, stays Skip.
		report := BuildReport(&ReportInput{
			Provider:       "nearcloud",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      NearcloudDefaultAllowFail,
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Errorf("nearcloud e2ee_usable: got %s, want Skip (deferred)", f.Status)
		}
		if !f.Enforced {
			t.Error("nearcloud: e2ee_usable should be enforced")
		}
		if !f.Deferred {
			t.Error("nearcloud: e2ee_usable should be deferred")
		}
	})

	t.Run("neardirect_enforced_e2ee_stays_skip", func(t *testing.T) {
		// NearDirect: e2ee_usable NOT in NeardirectDefaultAllowFail → enforced.
		// e2ee_usable is intentionally enforced for neardirect; do not add it
		// to NeardirectDefaultAllowFail without security review.
		report := BuildReport(&ReportInput{
			Provider:       "neardirect",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      NeardirectDefaultAllowFail,
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Errorf("neardirect e2ee_usable: got %s, want Skip (deferred)", f.Status)
		}
		if !f.Enforced {
			t.Error("neardirect: e2ee_usable should be enforced (not in NeardirectDefaultAllowFail)")
		}
		if !f.Deferred {
			t.Error("neardirect: e2ee_usable should be deferred")
		}
	})

	t.Run("chutes_enforced_e2ee_stays_skip", func(t *testing.T) {
		// Chutes: e2ee_usable NOT in ChutesDefaultAllowFail → enforced.
		report := BuildReport(&ReportInput{
			Provider:       "chutes",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      ChutesDefaultAllowFail,
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Errorf("chutes e2ee_usable: got %s, want Skip (deferred)", f.Status)
		}
		if !f.Enforced {
			t.Error("chutes: e2ee_usable should be enforced")
		}
		if !f.Deferred {
			t.Error("chutes: e2ee_usable should be deferred")
		}
	})

	t.Run("mark_usable_then_fail_roundtrip", func(t *testing.T) {
		// Simulate full lifecycle: build → MarkE2EEUsable → MarkE2EEFailed
		report := BuildReport(&ReportInput{
			Provider:       "nearcloud",
			Model:          "test-model",
			Raw:            raw,
			Nonce:          nonce,
			AllowFail:      NearcloudDefaultAllowFail,
			E2EEConfigured: true,
		})
		f := findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Fatalf("initial: got %s, want Skip", f.Status)
		}

		// Successful relay promotes to Pass.
		cloned := report.Clone()
		cloned.MarkE2EEUsable("E2EE roundtrip succeeded")
		f = findFactor(t, cloned, "e2ee_usable")
		if f.Status != Pass {
			t.Fatalf("after MarkE2EEUsable: got %s, want Pass", f.Status)
		}

		// Decryption failure demotes to Fail.
		failed := cloned.Clone()
		failed.MarkE2EEFailed("decryption error")
		f = findFactor(t, failed, "e2ee_usable")
		if f.Status != Fail {
			t.Errorf("after MarkE2EEFailed: got %s, want Fail", f.Status)
		}

		// Original is untouched.
		f = findFactor(t, report, "e2ee_usable")
		if f.Status != Skip {
			t.Error("original report should be unchanged after Clone+mutation")
		}

		// Cloned (Pass) is untouched.
		f = findFactor(t, cloned, "e2ee_usable")
		if f.Status != Pass {
			t.Error("cloned report (Pass) should be unchanged after further Clone+mutation")
		}
	})
}

// ---------------------------------------------------------------------------
// tdxQuoteVersion
// ---------------------------------------------------------------------------

func TestTDXQuoteVersion_Unknown(t *testing.T) {
	r := &TDXVerifyResult{} // quote is nil → default branch
	got := tdxQuoteVersion(r)
	if got != "Quote (unknown version)" {
		t.Errorf("tdxQuoteVersion (nil) = %q, want %q", got, "Quote (unknown version)")
	}
}

// ---------------------------------------------------------------------------
// evalGatewayNonceMatch
// ---------------------------------------------------------------------------

func TestEvalGatewayNonceMatch_Empty(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayNonceHex: ""}
	results := evalGatewayNonceMatch(in)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
	t.Logf("result: %s %s", results[0].Status, results[0].Detail)
}

func TestEvalGatewayNonceMatch_Mismatch(t *testing.T) {
	nonce := NewNonce()
	in := &ReportInput{
		Raw:             &RawAttestation{},
		GatewayNonce:    nonce,
		GatewayNonceHex: NewNonce().Hex(), // different nonce
	}
	results := evalGatewayNonceMatch(in)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
	t.Logf("result: %s %s", results[0].Status, results[0].Detail)
}

// ---------------------------------------------------------------------------
// evalGatewayComposeBinding
// ---------------------------------------------------------------------------

func TestEvalGatewayComposeBinding_NilCompose(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayCompose: nil}
	results := evalGatewayComposeBinding(in)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayComposeBinding_WithError(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		GatewayCompose: &ComposeBindingResult{
			Checked: true,
			Err:     errors.New("binding check failed"),
		},
	}
	results := evalGatewayComposeBinding(in)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayComposeBinding_Pass(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		GatewayCompose: &ComposeBindingResult{
			Checked: true,
			Err:     nil,
		},
	}
	results := evalGatewayComposeBinding(in)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

func TestEvalGatewayComposeBinding_ComposeHashAllow(t *testing.T) {
	compose := `{"manifest_version":"2"}`
	sum := sha256.Sum256([]byte(compose))
	match := hex.EncodeToString(sum[:])
	other := strings.Repeat("ab", sha256.Size)
	bound := &ComposeBindingResult{Checked: true}
	tests := []struct {
		name    string
		allow   []string
		binding *ComposeBindingResult
		sev     *SEVVerifyResult
		tdx     *TDXVerifyResult
		want    Status
		detail  string
	}{
		{"unset", nil, bound, nil, nil, Pass, ""},
		{"match", []string{other, match}, bound, nil, nil, Pass, "gateway_compose_hash_allow"},
		{"mismatch", []string{other}, bound, nil, nil, Fail, ""},
		{"no compose", []string{match}, nil, nil, nil, Fail, "no gateway app_compose"},
		{"quote not parseable", []string{match}, nil, nil, &TDXVerifyResult{ParseErr: errors.New("bad")}, Fail, "gateway TDX quote not parseable"},
		{"binding failed", []string{match}, &ComposeBindingResult{Checked: true, Err: errors.New("bad")}, nil, nil, Fail, ""},
		{"SEV-SNP gateway, unset", nil, nil, &SEVVerifyResult{}, nil, NotApplicable, ""},
		{"SEV-SNP gateway, set", []string{match}, nil, &SEVVerifyResult{}, nil, Fail, "the SEV-SNP gateway has no app_compose"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var policy MeasurementPolicy
			if tt.allow != nil {
				policy.Compose = &GatewayComposePolicy{HashAllow: map[string]struct{}{}}
				for _, h := range tt.allow {
					policy.Compose.HashAllow[h] = struct{}{}
				}
			}
			in := &ReportInput{
				Raw:            &RawAttestation{GatewayAppCompose: compose},
				GatewayCompose: tt.binding,
				GatewayPolicy:  policy,
				GatewaySEV:     tt.sev,
				GatewayTDX:     tt.tdx,
			}
			got := evalGatewayComposeBinding(in)[0]
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Errorf("got %v (%s), want %v with %q", got.Status, got.Detail, tt.want, tt.detail)
			}
		})
	}
	in := &ReportInput{Raw: &RawAttestation{}, GatewaySEV: &SEVVerifyResult{},
		GatewayPolicy: MeasurementPolicy{Compose: &GatewayComposePolicy{TemplateAllow: map[string]struct{}{other: {}}}}}
	if got := evalGatewayComposeBinding(in)[0]; got.Status != Fail || !strings.Contains(got.Detail, "the SEV-SNP gateway has no app_compose") {
		t.Errorf("template policy on an SEV-SNP gateway: %v (%s), want Fail", got.Status, got.Detail)
	}
}

// ---------------------------------------------------------------------------
// classifyRekorEntry — missing branches
// ---------------------------------------------------------------------------

func TestClassifyRekorEntry_ErrWithFulcioSigned(t *testing.T) {
	// r.Err != nil && img.Provenance == FulcioSigned → rekorFailed
	r := &RekorProvenance{Err: errors.New("fetch failed")}
	img := &ImageProvenance{Provenance: FulcioSigned}
	kind, detail := classifyRekorEntry(r, img, "myrepo/img", nil)
	if kind != rekorFailed {
		t.Errorf("kind = %v, want rekorFailed", kind)
	}
	if detail == "" {
		t.Error("expected non-empty failDetail for FulcioSigned fetch error")
	}
}

func TestClassifyRekorEntry_ErrWithoutFulcio(t *testing.T) {
	// r.Err != nil without a compose-only exemption → rekorFailed
	r := &RekorProvenance{Err: errors.New("fetch failed")}
	kind, detail := classifyRekorEntry(r, nil, "myrepo/img", nil)
	if kind != rekorFailed {
		t.Errorf("kind = %v, want rekorFailed", kind)
	}
	if detail == "" {
		t.Error("expected non-empty failDetail for Rekor fetch error")
	}
}

func TestClassifyRekorEntry_NoPolicyNoCert(t *testing.T) {
	// scPolicy==nil && !r.HasCert → rekorSigstore
	r := &RekorProvenance{HasCert: false}
	kind, _ := classifyRekorEntry(r, nil, "myrepo/img", nil)
	if kind != rekorSigstore {
		t.Errorf("kind = %v, want rekorSigstore", kind)
	}
}

func TestClassifyRekorEntry_NoPolicyWithCertBadIssuer(t *testing.T) {
	// scPolicy==nil && r.HasCert && bad OIDCIssuer → rekorFailed
	r := &RekorProvenance{HasCert: true, OIDCIssuer: "https://evil.com"}
	kind, detail := classifyRekorEntry(r, nil, "myrepo/img", nil)
	if kind != rekorFailed {
		t.Errorf("kind = %v, want rekorFailed", kind)
	}
	if detail == "" {
		t.Error("expected non-empty failDetail for bad OIDC issuer")
	}
}

func TestClassifyRekorEntry_NoPolicyWithCertGoodIssuer(t *testing.T) {
	// scPolicy==nil && r.HasCert && correct OIDCIssuer → rekorFulcio
	r := &RekorProvenance{
		HasCert:    true,
		OIDCIssuer: "https://token.actions.githubusercontent.com",
	}
	kind, _ := classifyRekorEntry(r, nil, "myrepo/img", nil)
	if kind != rekorFulcio {
		t.Errorf("kind = %v, want rekorFulcio", kind)
	}
}

func TestClassifyRekorEntry_DefaultNotInPolicy(t *testing.T) {
	// img==nil && scPolicy!=nil no longer fails build transparency solely
	// because the component name is unknown; component_recognition owns that.
	r := &RekorProvenance{}
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{{Repo: "other/repo", ModelTier: true}},
	}
	kind, detail := classifyRekorEntry(r, nil, "myrepo/img", scPolicy)
	if kind != rekorSigstore {
		t.Errorf("kind = %v, want rekorSigstore", kind)
	}
	if detail != "" {
		t.Errorf("failDetail = %q, want empty", detail)
	}
}

func TestClassifyRekorEntry_SigstorePresentNoKeyCheck(t *testing.T) {
	// img != nil, SigstorePresent, no KeyFingerprint → rekorSigstore
	r := &RekorProvenance{}
	img := &ImageProvenance{Provenance: SigstorePresent, KeyFingerprint: ""}
	kind, _ := classifyRekorEntry(r, img, "myrepo/img", nil)
	if kind != rekorSigstore {
		t.Errorf("kind = %v, want rekorSigstore", kind)
	}
}

// ---------------------------------------------------------------------------
// buildTransparencyNoRekor
// ---------------------------------------------------------------------------

func TestBuildTransparencyNoRekor_WithScPolicy(t *testing.T) {
	scPolicy := &SupplyChainPolicy{Images: []ImageProvenance{{Repo: "example/app", ModelTier: true, Provenance: FulcioSigned}}}
	in := &ReportInput{Raw: &RawAttestation{}}
	result := buildTransparencyNoRekor(in, scPolicy)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
	t.Logf("detail: %s", result.Detail)
}

func TestBuildTransparencyNoRekor_WithComposeHash(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{ComposeHash: "abc123deadbeef"},
	}
	result := buildTransparencyNoRekor(in, nil)
	if result.Status != Skip {
		t.Errorf("status = %v, want Skip", result.Status)
	}
	t.Logf("detail: %s", result.Detail)
}

func TestBuildTransparencyNoRekor_Chutes(t *testing.T) {
	// Chutes format check removed from evaluator — handled by applicability layer.
	// Without applicability, the evaluator returns Fail for no Rekor data.
	in := &ReportInput{
		Raw: &RawAttestation{BackendFormat: FormatChutes},
	}
	result := buildTransparencyNoRekor(in, nil)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
	t.Logf("detail: %s", result.Detail)
}

func TestBuildTransparencyNoRekor_NoRekorFail(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{}, // no ComposeHash, not Chutes, scPolicy nil
	}
	result := buildTransparencyNoRekor(in, nil)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

// ---------------------------------------------------------------------------
// checkComponentRepoPolicy — missing branches
// ---------------------------------------------------------------------------

func TestCheckComponentRepoPolicy_NoComponentRepos(t *testing.T) {
	// Empty Inventory means no compose component repos were extracted.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{{Repo: "myrepo/img", ModelTier: true}},
	}
	in := &ReportInput{Raw: &RawAttestation{}}
	result, done := checkComponentRepoPolicy(in, scPolicy)
	if !done {
		t.Error("expected done=true when no component repos")
	}
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

func TestCheckComponentRepoPolicy_GatewayPolicyNoGatewayRepos(t *testing.T) {
	// Policy has gateway components, the report carries gateway evidence,
	// but no gateway component repos were extracted → fail.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "myrepo/model", ModelTier: true},
			{Repo: "myrepo/gateway", GatewayTier: true},
		},
	}
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		Inventory:  testTierInventory([]string{"myrepo/model"}, nil),
	}
	result, done := checkComponentRepoPolicy(in, scPolicy)
	if !done {
		t.Error("expected done=true when gateway policy exists but no gateway component repos")
	}
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

func TestCheckComponentRepoPolicy_GatewayPolicyNoGatewayEvidence(t *testing.T) {
	// Policy has gateway components, but this report carries no gateway
	// evidence (a provider can serve gateway and non-gateway formats under
	// one name — venice dstack vs ACI/1). The gateway repo requirement must
	// not fail the non-gateway format.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "myrepo/model", ModelTier: true},
			{Repo: "myrepo/gateway", GatewayTier: true},
		},
	}
	in := &ReportInput{
		Raw:       &RawAttestation{},
		Inventory: testTierInventory([]string{"myrepo/model"}, nil),
	}
	if result, done := checkComponentRepoPolicy(in, scPolicy); done {
		t.Errorf("expected no policy violation without gateway evidence, got %+v", result)
	}
}

func TestCheckComponentRepoPolicy_GatewayRepoNotInPolicy(t *testing.T) {
	// Policy has gateway components, but the provided gateway repo is not allowed.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "myrepo/model", ModelTier: true},
			{Repo: "myrepo/gateway", GatewayTier: true},
		},
	}
	in := &ReportInput{
		Raw:       &RawAttestation{},
		Inventory: testTierInventory([]string{"myrepo/model"}, []string{"attacker/evil-gateway"}),
	}
	result, done := checkComponentRepoPolicy(in, scPolicy)
	if !done {
		t.Error("expected done=true when gateway repo not in policy")
	}
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

func TestCheckComponentRepoPolicy_UnexpectedGatewayRepos(t *testing.T) {
	// Policy has no gateway components but gateway repos are present → fail.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "myrepo/model", ModelTier: true},
		},
	}
	in := &ReportInput{
		Raw:       &RawAttestation{},
		Provider:  "testprovider",
		Inventory: testTierInventory([]string{"myrepo/model"}, []string{"unexpected/gateway"}),
	}
	result, done := checkComponentRepoPolicy(in, scPolicy)
	if !done {
		t.Error("expected done=true for unexpected gateway repos")
	}
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

func TestCheckComponentRepoPolicy_AllPass(t *testing.T) {
	// Model repo in policy, no gateway policy → pass.
	scPolicy := &SupplyChainPolicy{
		Images: []ImageProvenance{
			{Repo: "myrepo/model", ModelTier: true},
		},
	}
	in := &ReportInput{
		Raw:       &RawAttestation{},
		Inventory: testTierInventory([]string{"myrepo/model"}, nil),
	}
	_, done := checkComponentRepoPolicy(in, scPolicy)
	if done {
		t.Error("expected done=false when all repos pass")
	}
}

// ---------------------------------------------------------------------------
// evalGatewayMeasurement
// ---------------------------------------------------------------------------

func TestEvalGatewayTDXMeasurement_NilGatewayTDX(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayTDX: nil}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_NoPolicy(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		// No GatewayPolicy configured → both HasMRTDPolicy and HasMRSeamPolicy are false
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_MRTDFail(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{MRTD: []byte{0xaa, 0xbb}},
		GatewayPolicy: MeasurementPolicy{
			MRTDAllow: map[string]struct{}{"ccdd": {}},
		},
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_MRTDPass(t *testing.T) {
	mrtd := []byte{0xaa, 0xbb}
	mrtdHex := hex.EncodeToString(mrtd)
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{MRTD: mrtd},
		GatewayPolicy: MeasurementPolicy{
			MRTDAllow: map[string]struct{}{mrtdHex: {}},
		},
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_MRSeamFail(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{MRSeam: []byte{0x01}},
		GatewayPolicy: MeasurementPolicy{
			MRSeamAllow: map[string]struct{}{"ffff": {}},
		},
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_BothMatch(t *testing.T) {
	mrtd := []byte{0xaa}
	mrseam := []byte{0xbb}
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{MRTD: mrtd, MRSeam: mrseam},
		GatewayPolicy: MeasurementPolicy{
			MRTDAllow:   map[string]struct{}{hex.EncodeToString(mrtd): {}},
			MRSeamAllow: map[string]struct{}{hex.EncodeToString(mrseam): {}},
		},
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

func TestEvalGatewayTDXMeasurement_MRSeamOnlyPass(t *testing.T) {
	mrseam := []byte{0xcc}
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{MRSeam: mrseam},
		GatewayPolicy: MeasurementPolicy{
			MRSeamAllow: map[string]struct{}{hex.EncodeToString(mrseam): {}},
		},
	}
	results := evalGatewayMeasurement(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
	if !strings.Contains(results[0].Detail, "gateway MRSEAM") {
		t.Errorf("detail %q should contain 'gateway MRSEAM'", results[0].Detail)
	}
}

// ---------------------------------------------------------------------------
// evalGatewayHardwareConfig
// ---------------------------------------------------------------------------

func TestEvalGatewayTDXHardwareConfig_NilGatewayTDX(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayTDX: nil}
	results := evalGatewayHardwareConfig(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXHardwareConfig_NoRTMR0Policy(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayTDX: &TDXVerifyResult{}}
	results := evalGatewayHardwareConfig(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXHardwareConfig_RTMR0Fail(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		GatewayPolicy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{{("wronghex"): {}}},
		},
	}
	results := evalGatewayHardwareConfig(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXHardwareConfig_RTMR0Pass(t *testing.T) {
	var rtmr0 [48]byte
	rtmr0Hex := hex.EncodeToString(rtmr0[:])
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{RTMRs: [4][48]byte{rtmr0}},
		GatewayPolicy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{{rtmr0Hex: {}}},
		},
	}
	results := evalGatewayHardwareConfig(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

// ---------------------------------------------------------------------------
// evalGatewayBootConfig
// ---------------------------------------------------------------------------

func TestEvalGatewayTDXBootConfig_NilGatewayTDX(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayTDX: nil}
	results := evalGatewayBootConfig(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXBootConfig_NoPolicy(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}, GatewayTDX: &TDXVerifyResult{}}
	results := evalGatewayBootConfig(in)
	if results[0].Status != Skip {
		t.Errorf("status = %v, want Skip", results[0].Status)
	}
}

func TestEvalGatewayTDXBootConfig_RTMR1Fail(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		GatewayPolicy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{
				0: nil,
				1: {("wronghex"): {}},
			},
		},
	}
	results := evalGatewayBootConfig(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXBootConfig_Pass(t *testing.T) {
	var rtmr1, rtmr2 [48]byte
	rtmr1Hex := hex.EncodeToString(rtmr1[:])
	rtmr2Hex := hex.EncodeToString(rtmr2[:])
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		GatewayPolicy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{
				0: nil,
				1: {rtmr1Hex: {}},
				2: {rtmr2Hex: {}},
			},
		},
	}
	results := evalGatewayBootConfig(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

func TestEvalGatewayTDXBootConfig_PassRTMR2Only(t *testing.T) {
	// Only RTMR2 configured — loop iteration for i=1 hits `continue`.
	var rtmrs [4][48]byte
	rtmr2Hex := hex.EncodeToString(rtmrs[2][:])
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{},
		GatewayPolicy: MeasurementPolicy{
			RTMRAllow: [4]map[string]struct{}{
				1: nil,
				2: {rtmr2Hex: {}},
			},
		},
	}
	results := evalGatewayBootConfig(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

// ---------------------------------------------------------------------------
// evalGatewayReportDataBinding
// ---------------------------------------------------------------------------

func TestEvalGatewayTDXReportDataBinding_ParseErr(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{ParseErr: errors.New("bad quote")},
	}
	results := evalGatewayReportDataBinding(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXReportDataBinding_BindingErr(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{ReportDataBindingErr: errors.New("nonce mismatch")},
	}
	results := evalGatewayReportDataBinding(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

func TestEvalGatewayTDXReportDataBinding_Pass(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{ReportDataBindingDetail: "binding verified"},
	}
	results := evalGatewayReportDataBinding(in)
	if results[0].Status != Pass {
		t.Errorf("status = %v, want Pass", results[0].Status)
	}
}

func TestEvalGatewayTDXReportDataBinding_NoDetail(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{}, // no ParseErr, no BindingErr, no Detail
	}
	results := evalGatewayReportDataBinding(in)
	if results[0].Status != Fail {
		t.Errorf("status = %v, want Fail", results[0].Status)
	}
}

// ---------------------------------------------------------------------------
// tdxQuoteVersion — QuoteV4 and QuoteV5 branches
// ---------------------------------------------------------------------------

func TestTDXQuoteVersion_QuoteV4(t *testing.T) {
	r := &TDXVerifyResult{quote: &pb.QuoteV4{}}
	if got := tdxQuoteVersion(r); got != "QuoteV4" {
		t.Errorf("tdxQuoteVersion(QuoteV4) = %q, want \"QuoteV4\"", got)
	}
}

func TestTDXQuoteVersion_QuoteV5(t *testing.T) {
	r := &TDXVerifyResult{quote: &pb.QuoteV5{}}
	if got := tdxQuoteVersion(r); got != "QuoteV5" {
		t.Errorf("tdxQuoteVersion(QuoteV5) = %q, want \"QuoteV5\"", got)
	}
}

// ---------------------------------------------------------------------------
// validateEd25519Hex — missing branch (invalid hex)
// ---------------------------------------------------------------------------

func TestValidateEd25519Hex_WrongLength(t *testing.T) {
	if err := validateEd25519Hex("abc"); err == nil {
		t.Error("expected error for wrong-length string")
	}
}

func TestValidateEd25519Hex_InvalidHex(t *testing.T) {
	// 64 chars, but not valid hex
	s := strings.Repeat("g", 64)
	if err := validateEd25519Hex(s); err == nil {
		t.Error("expected error for non-hex string")
	}
}

// --------------------------------------------------------------------------
// evalGatewayCPUIDRegistry
// --------------------------------------------------------------------------

func TestEvalGatewayCPUIDRegistry_Registered(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayPoC: &PoCResult{Registered: true, Label: "test-machine"},
	}
	assertSingleFactor(t, evalGatewayCPUIDRegistry(in), Pass)
}

func TestEvalGatewayCPUIDRegistry_PoCErr(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayPoC: &PoCResult{Registered: false, Err: errors.New("network error")},
	}
	assertSingleFactor(t, evalGatewayCPUIDRegistry(in), Skip)
}

func TestEvalGatewayCPUIDRegistry_NotRegistered(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayPoC: &PoCResult{Registered: false},
	}
	assertSingleFactor(t, evalGatewayCPUIDRegistry(in), Fail)
}

func TestEvalGatewayCPUIDRegistry_NoPoCWithPPID(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{PPID: "deadbeef12345678"},
	}
	assertSingleFactor(t, evalGatewayCPUIDRegistry(in), Skip)
}

func TestEvalGatewayCPUIDRegistry_NoPoCNoTDX(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
	}
	assertSingleFactor(t, evalGatewayCPUIDRegistry(in), Skip)
}

// --------------------------------------------------------------------------
// evalGatewayEventLogIntegrity
// --------------------------------------------------------------------------

func TestEvalGatewayEventLogIntegrity_ParseErr(t *testing.T) {
	in := &ReportInput{
		Raw:             &RawAttestation{},
		GatewayTDX:      &TDXVerifyResult{ParseErr: errors.New("bad quote")},
		GatewayEventLog: []EventLogEntry{{IMR: 0, Digest: strings.Repeat("00", 48)}},
	}
	assertSingleFactor(t, evalGatewayEventLogIntegrity(in), Skip)
}

func TestEvalGatewayEventLogIntegrity_BadDigestHex(t *testing.T) {
	in := &ReportInput{
		Raw:             &RawAttestation{},
		GatewayTDX:      &TDXVerifyResult{},
		GatewayEventLog: []EventLogEntry{{IMR: 0, Digest: "not-hex"}},
	}
	assertSingleFactor(t, evalGatewayEventLogIntegrity(in), Fail)
}

func TestEvalGatewayEventLogIntegrity_RTMRMismatch(t *testing.T) {
	digest := strings.Repeat("aa", 48) // 96 hex chars
	in := &ReportInput{
		Raw:             &RawAttestation{},
		GatewayTDX:      &TDXVerifyResult{}, // RTMRs all zero — won't match replayed value
		GatewayEventLog: []EventLogEntry{{IMR: 0, Digest: digest}},
	}
	assertSingleFactor(t, evalGatewayEventLogIntegrity(in), Fail)
}

func TestEvalGatewayEventLogIntegrity_AllMatch(t *testing.T) {
	// Compute RTMR[0] after extending with all-aa digest from all-zero state.
	digestBytes := make([]byte, 48)
	for i := range digestBytes {
		digestBytes[i] = 0xaa
	}
	var zero [48]byte
	h := sha512.New384()
	h.Write(zero[:])
	h.Write(digestBytes)
	var expectedRTMR [48]byte
	copy(expectedRTMR[:], h.Sum(nil))

	var rtmrs [4][48]byte
	rtmrs[0] = expectedRTMR

	in := &ReportInput{
		Raw:             &RawAttestation{},
		GatewayTDX:      &TDXVerifyResult{RTMRs: rtmrs},
		GatewayEventLog: []EventLogEntry{{IMR: 0, Digest: strings.Repeat("aa", 48)}},
	}
	assertSingleFactor(t, evalGatewayEventLogIntegrity(in), Pass)
}

// --------------------------------------------------------------------------
// evalGatewayQuotePresent
// --------------------------------------------------------------------------

func TestEvalGatewayTDXQuotePresent_Nil(t *testing.T) {
	in := &ReportInput{Raw: &RawAttestation{}}
	assertSingleFactor(t, evalGatewayQuotePresent(in), Fail)
}

func TestEvalGatewayTDXQuotePresent_Pass(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{GatewayIntelQuote: "deadbeef"},
		GatewayTDX: &TDXVerifyResult{},
	}
	assertSingleFactor(t, evalGatewayQuotePresent(in), Pass)
}

// --------------------------------------------------------------------------
// evalGatewayParseDependent
// --------------------------------------------------------------------------

func TestEvalGatewayTDXParseDependent_ParseErr(t *testing.T) {
	in := &ReportInput{
		Raw:        &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{ParseErr: errors.New("bad quote")},
	}
	results := evalGatewayParseDependent(in)
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}
	if results[0].Status != Fail {
		t.Errorf("first result status = %v, want Fail", results[0].Status)
	}
	for i := 1; i < 4; i++ {
		if results[i].Status != Skip {
			t.Errorf("result[%d] status = %v, want Skip", i, results[i].Status)
		}
	}
}

func TestEvalGatewayTDXParseDependent_Errors(t *testing.T) {
	in := &ReportInput{
		Raw: &RawAttestation{},
		GatewayTDX: &TDXVerifyResult{
			CertChainErr: errors.New("cert chain failed"),
			SignatureErr: errors.New("sig failed"),
			DebugEnabled: true,
		},
	}
	results := evalGatewayParseDependent(in)
	if len(results) != 4 {
		t.Fatalf("expected 4 results, got %d", len(results))
	}
	// gateway_tee_quote_structure always passes when ParseErr == nil.
	if results[0].Status != Pass {
		t.Errorf("gateway_tee_quote_structure = %v, want Pass", results[0].Status)
	}
	// cert chain, signature, debug should all fail.
	for _, r := range results[1:] {
		if r.Status != Fail {
			t.Errorf("result %q = %v, want Fail", r.Name, r.Status)
		}
	}
}

// --------------------------------------------------------------------------
// validateSecp256k1Hex — invalid hex branch
// --------------------------------------------------------------------------

func TestValidateSecp256k1Hex_InvalidHex(t *testing.T) {
	// 130 chars starting with "04" (correct prefix/length) but non-hex chars.
	s := "04" + strings.Repeat("g", 128)
	err := validateSecp256k1Hex(s)
	t.Logf("validateSecp256k1Hex(non-hex chars): err=%v", err)
	if err == nil {
		t.Error("expected error for non-hex chars in secp256k1 key")
	}
}

// --------------------------------------------------------------------------
// containsFold — empty value branch
// --------------------------------------------------------------------------

func TestContainsFold_EmptyValue(t *testing.T) {
	got := containsFold("", []string{"allowed"})
	t.Logf("containsFold(empty): %v", got)
	if got {
		t.Error("expected false for empty value")
	}
}

// --------------------------------------------------------------------------
// nrasDiagDetail — more-than-8-GPUs branch
// --------------------------------------------------------------------------

func TestNrasDiagDetail_ManyGPUs(t *testing.T) {
	// 9 GPUs with distinct errors (so allSameError returns false) →
	// triggers the "... and N more GPUs" branch when i >= 8.
	diags := make([]NRASGPUDiag, 9)
	for i := range diags {
		diags[i] = NRASGPUDiag{
			GPUID:        "GPU-" + strings.Repeat("x", i+1),
			ErrorDetails: strings.Repeat("error", i+1), // each GPU has a different error
		}
	}
	result := nrasDiagDetail(&NvidiaVerifyResult{GPUDiags: diags})
	t.Logf("nrasDiagDetail(9 GPUs): %q", result)
	if !strings.Contains(result, "more GPU") {
		t.Errorf("expected 'more GPU' in result, got: %q", result)
	}
}

// --------------------------------------------------------------------------
// evalTDXTCBCurrent — missing branches
// --------------------------------------------------------------------------

// TestEvalTDXTCBCurrent_OutOfDateWithAdvisories covers the AdvisoryIDs branch
// inside the OutOfDate/Revoked case (L790-792 of report.go).
func TestEvalTDXTCBCurrent_OutOfDateWithAdvisories(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	tdx := &TDXVerifyResult{
		TeeTCBSVN:   make([]byte, 16),
		TcbStatus:   "OutOfDate",
		AdvisoryIDs: []string{"INTEL-SA-00615"},
	}
	f := assertSingleFactor(t, evalTEETCBCurrent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx}), Fail)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "INTEL-SA-00615") {
		t.Errorf("detail should contain advisory ID: %s", f.Detail)
	}
}

// TestEvalTDXTCBCurrent_CollateralErrFailsClosed verifies that a non-nil
// CollateralErr fails closed with error detail instead of skipping.
func TestEvalTDXTCBCurrent_CollateralErrFailsClosed(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	tdx := &TDXVerifyResult{
		TeeTCBSVN:     []byte{0x07, 0x01},
		CollateralErr: errors.New("pcs timeout"),
	}
	f := assertSingleFactor(t, evalTEETCBCurrent(&ReportInput{Raw: raw, Nonce: nonce, TDX: tdx}), Fail)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "pcs timeout") {
		t.Errorf("detail should contain error: %s", f.Detail)
	}
}

// --------------------------------------------------------------------------
// evalNvidiaPayloadPresent — GPUEvidence path
// --------------------------------------------------------------------------

// TestEvalNvidiaPayloadPresent_GPUEvidence covers L826-828: GPUEvidence is
// non-empty and NvidiaPayload is absent → Pass for SPDM format.
func TestEvalNvidiaPayloadPresent_GPUEvidence(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.GPUEvidence = []GPUEvidence{{Certificate: "abc", Evidence: "def", Arch: "HOPPER"}}
	f := assertSingleFactor(t, evalNvidiaPayloadPresent(&ReportInput{Raw: raw}), Pass)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "SPDM") {
		t.Errorf("detail should mention SPDM format: %s", f.Detail)
	}
}

// --------------------------------------------------------------------------
// evalNvidiaSignature, evalNvidiaClaims, evalNvidiaClientNonceBound:
// Nvidia == nil but payload present → Fail/Skip
// --------------------------------------------------------------------------

// TestEvalNvidiaSignature_NilNvidiaWithPayload covers L836: Nvidia=nil but
// NvidiaPayload is present → Fail (verification was not attempted).
func TestEvalNvidiaSignature_NilNvidiaWithPayload(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.NvidiaPayload = `{"evidence_list":[]}`
	f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw, Nvidia: nil}), Fail)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "not attempted") {
		t.Errorf("detail should mention not attempted: %s", f.Detail)
	}
}

// Claims of NVIDIA evidence that did not verify are not checked, whatever
// its format. A verified SPDM result has no claims to check.
func TestEvalNvidiaClaims_Verification(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GPUEvidence = []GPUEvidence{{Arch: "HOPPER"}}
	for _, tc := range []struct {
		name   string
		nv     *NvidiaVerifyResult
		want   Status
		detail string
	}{
		{"not reached", &NvidiaVerifyResult{SignatureErr: errors.New("GPU requester nonce: e2e_pubkey absent")}, Fail, "NVIDIA evidence was not verified; claims not checked"},
		{"spdm signature failed", &NvidiaVerifyResult{Format: "SPDM", GPUCount: 1, SignatureErr: errors.New("requester nonce mismatch")}, Fail, "NVIDIA evidence was not verified; claims not checked"},
		{"eat signature failed", &NvidiaVerifyResult{Format: "EAT", GPUCount: 1, SignatureErr: errors.New("bad cert chain")}, Fail, "NVIDIA evidence was not verified; claims not checked"},
		{"spdm verified", &NvidiaVerifyResult{Format: "SPDM", GPUCount: 1, Arch: "HOPPER", Nonce: nonce.Hex(), SignaturesVerified: true}, NotApplicable, "SPDM evidence carries no claims; the measurements are compared by NRAS (nvidia_nras_verified)"},
		{"eat verified", &NvidiaVerifyResult{Format: "EAT", GPUCount: 1, Arch: "HOPPER", Nonce: nonce.Hex(), SignaturesVerified: true}, Pass, "EAT: top-level nonce matches the client nonce (arch reported: HOPPER, 1 GPUs)"},
		{"eat nonce mismatch", &NvidiaVerifyResult{Format: "EAT", GPUCount: 1, Arch: "HOPPER", ClaimsErr: errors.New("EAT nonce mismatch")}, Fail, "claims invalid: EAT nonce mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := assertSingleFactor(t, evalNvidiaClaims(&ReportInput{Raw: raw, Nvidia: tc.nv}), tc.want)
			if f.Detail != tc.detail {
				t.Errorf("detail = %q, want %q", f.Detail, tc.detail)
			}
		})
	}
}

// A verification that failed before it reached a signature says so.
func TestEvalNvidiaSignature_NotReached(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GPUEvidence = []GPUEvidence{{Arch: "HOPPER"}}
	f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw,
		Nvidia: &NvidiaVerifyResult{SignatureErr: errors.New("GPU requester nonce: e2e_pubkey absent")}}), Fail)
	if f.Detail != "NVIDIA evidence was not verified: GPU requester nonce: e2e_pubkey absent" {
		t.Errorf("detail = %q", f.Detail)
	}
	f = assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw,
		Nvidia: &NvidiaVerifyResult{Format: "SPDM", SignatureErr: errors.New("bad sig")}}), Fail)
	if f.Detail != "NVIDIA evidence was not verified: bad sig" {
		t.Errorf("detail = %q", f.Detail)
	}
}

// EAT evidence whose top-level nonce does not match returns before any
// signature is checked: nvidia_signature must not pass it.
func TestEvalNvidiaSignature_EATNonceMismatch(t *testing.T) {
	nonce := NewNonce()
	payload := `{"arch":"HOPPER","nonce":"` + NewNonce().Hex() + `","evidence_list":[{"arch":"HOPPER","certificate":"x","evidence":"y"}]}`
	nv := VerifyNVIDIAPayload(context.Background(), payload, nonce)
	if nv.SignaturesVerified || nv.ClaimsErr == nil {
		t.Fatalf("result = %+v, want a claims error and no verified signatures", nv)
	}
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.NvidiaPayload = payload
	f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw, Nvidia: nv}), Fail)
	if !strings.HasPrefix(f.Detail, "NVIDIA evidence was not verified: EAT nonce mismatch") {
		t.Errorf("detail = %q", f.Detail)
	}
}

// SPDM verification of an empty evidence list checks no signature.
func TestEvalNvidiaSignature_SPDMEmptyEvidence(t *testing.T) {
	nonce := NewNonce()
	nv := VerifyNVIDIAGPUDirect(context.Background(), nil, nonce, nonce)
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GPUEvidence = []GPUEvidence{}
	f := assertSingleFactor(t, evalNvidiaSignature(&ReportInput{Raw: raw, Nvidia: nv}), Fail)
	if f.Detail != "NVIDIA evidence was not verified: GPU evidence list is empty" {
		t.Errorf("detail = %q", f.Detail)
	}
}

// TestEvalNvidiaClaims_NilNvidiaWithPayload covers L848: Nvidia=nil but
// NvidiaPayload is present → Fail (verification was not attempted).
func TestEvalNvidiaClaims_NilNvidiaWithPayload(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.NvidiaPayload = `{"evidence_list":[]}`
	f := assertSingleFactor(t, evalNvidiaClaims(&ReportInput{Raw: raw, Nvidia: nil}), Fail)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "not attempted") {
		t.Errorf("detail should mention not attempted: %s", f.Detail)
	}
}

// TestEvalNvidiaClientNonceBound_NilNvidiaWithPayload covers L860: Nvidia=nil
// but NvidiaPayload is present → Skip (verification not attempted).
func TestEvalNvidiaClientNonceBound_NilNvidiaWithPayload(t *testing.T) {
	nonce := NewNonce()
	sigKey := validSigningKey(t)
	raw := buildMinimalRaw(nonce, sigKey)
	raw.NvidiaPayload = `{"evidence_list":[]}`
	f := assertSingleFactor(t, evalNvidiaClientNonceBound(&ReportInput{Raw: raw, Nonce: nonce, Nvidia: nil}), Skip)
	t.Logf("detail: %s", f.Detail)
	if !strings.Contains(f.Detail, "not attempted") {
		t.Errorf("detail should mention not attempted: %s", f.Detail)
	}
}

// --------------------------------------------------------------------------
// nrasDiagDetail — default branch
// --------------------------------------------------------------------------

// TestNrasDiagDetail_NoClaimsGPU covers the default branch (L921-922) when
// a GPU has neither ErrorDetails nor MeasRes.
func TestNrasDiagDetail_NoClaimsGPU(t *testing.T) {
	diags := []NRASGPUDiag{{GPUID: "GPU-00000001"}} // no ErrorDetails, no MeasRes
	result := nrasDiagDetail(&NvidiaVerifyResult{GPUDiags: diags})
	t.Logf("nrasDiagDetail(no claims GPU): %q", result)
	if !strings.Contains(result, "no diagnostic claims") {
		t.Errorf("expected 'no diagnostic claims' in result, got: %q", result)
	}
}

// --------------------------------------------------------------------------
// rekorProvenanceResult — Fulcio and Sigstore error paths
// --------------------------------------------------------------------------

// TestRekorProvenanceResult_FulcioSETErr covers L1214-1217: rekorFulcio case
// with SETErr set → Fail.
func TestRekorProvenanceResult_FulcioSETErr(t *testing.T) {
	raw := buildMinimalRaw(NewNonce(), validSigningKey(t))
	in := &ReportInput{
		Raw: raw,
		Rekor: []RekorProvenance{{
			HasCert:    true,
			OIDCIssuer: "https://token.actions.githubusercontent.com",
			SourceRepo: "example/app",
			SETErr:     errors.New("SET parse failed"),
		}},
		Inventory: testInventory(map[string]string{"": "example/app"}),
	}
	result := rekorProvenanceResult(in, nil)
	t.Logf("result: %+v", result)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
	if !strings.Contains(result.Detail, "SET verification failed") {
		t.Errorf("detail should mention SET: %s", result.Detail)
	}
}

// TestRekorProvenanceResult_FulcioInclusionErr covers L1218-1221: rekorFulcio
// case with InclusionErr set → Fail.
func TestRekorProvenanceResult_FulcioInclusionErr(t *testing.T) {
	raw := buildMinimalRaw(NewNonce(), validSigningKey(t))
	in := &ReportInput{
		Raw: raw,
		Rekor: []RekorProvenance{{
			HasCert:      true,
			OIDCIssuer:   "https://token.actions.githubusercontent.com",
			SourceRepo:   "example/app",
			SETVerified:  true,
			InclusionErr: errors.New("inclusion proof failed"),
		}},
		Inventory: testInventory(map[string]string{"": "example/app"}),
	}
	result := rekorProvenanceResult(in, nil)
	t.Logf("result: %+v", result)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
	if !strings.Contains(result.Detail, "inclusion proof") {
		t.Errorf("detail should mention inclusion proof: %s", result.Detail)
	}
}

// TestRekorProvenanceResult_SigstoreSETErr covers L1233-1236: rekorSigstore
// case with SETErr set → Fail.
func TestRekorProvenanceResult_SigstoreSETErr(t *testing.T) {
	raw := buildMinimalRaw(NewNonce(), validSigningKey(t))
	in := &ReportInput{
		Raw: raw,
		Rekor: []RekorProvenance{{
			HasCert: false,
			SETErr:  errors.New("sigstore SET failed"),
		}},
		Inventory: testInventory(map[string]string{"": "example/app"}),
	}
	result := rekorProvenanceResult(in, nil)
	t.Logf("result: %+v", result)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

// TestRekorProvenanceResult_SigstoreInclusionErr covers L1241-1244:
// rekorSigstore case with InclusionErr set → Fail.
func TestRekorProvenanceResult_SigstoreInclusionErr(t *testing.T) {
	raw := buildMinimalRaw(NewNonce(), validSigningKey(t))
	in := &ReportInput{
		Raw: raw,
		Rekor: []RekorProvenance{{
			HasCert:      false,
			SETVerified:  true,
			InclusionErr: errors.New("merkle proof failed"),
		}},
		Inventory: testInventory(map[string]string{"": "example/app"}),
	}
	result := rekorProvenanceResult(in, nil)
	t.Logf("result: %+v", result)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

// TestRekorProvenanceResult_SigstoreNotInclusionVerified covers L1245-1248:
// rekorSigstore case where InclusionVerified is false → Fail.
func TestRekorProvenanceResult_SigstoreNotInclusionVerified(t *testing.T) {
	raw := buildMinimalRaw(NewNonce(), validSigningKey(t))
	in := &ReportInput{
		Raw: raw,
		Rekor: []RekorProvenance{{
			HasCert:           false,
			SETVerified:       true,
			InclusionVerified: false,
		}},
		Inventory: testInventory(map[string]string{"": "example/app"}),
	}
	result := rekorProvenanceResult(in, nil)
	t.Logf("result: %+v", result)
	if result.Status != Fail {
		t.Errorf("status = %v, want Fail", result.Status)
	}
}

// --------------------------------------------------------------------------
// verifyFulcioEntry — missing branches
// --------------------------------------------------------------------------

// TestVerifyFulcioEntry_NonFulcioCert covers L1264-1266: entry has a
// non-Fulcio X.509 certificate (HasNonFulcioCert=true, HasCert=false).
func TestVerifyFulcioEntry_NonFulcioCert(t *testing.T) {
	img := &ImageProvenance{
		OIDCIssuer:  "https://token.actions.githubusercontent.com",
		SourceRepos: []string{"example/app"},
	}
	r := &RekorProvenance{HasNonFulcioCert: true}
	detail, failed := verifyFulcioEntry(r, img, "example/app")
	t.Logf("detail: %s, failed: %v", detail, failed)
	if !failed {
		t.Error("expected failure for non-Fulcio cert")
	}
	if !strings.Contains(detail, "non-Fulcio") {
		t.Errorf("detail should mention non-Fulcio: %s", detail)
	}
}

// TestVerifyFulcioEntry_NoCert covers L1267-1269: entry has no certificate
// at all (HasCert=false, HasNonFulcioCert=false).
func TestVerifyFulcioEntry_NoCert(t *testing.T) {
	img := &ImageProvenance{
		OIDCIssuer:  "https://token.actions.githubusercontent.com",
		SourceRepos: []string{"example/app"},
	}
	r := &RekorProvenance{}
	detail, failed := verifyFulcioEntry(r, img, "example/app")
	t.Logf("detail: %s, failed: %v", detail, failed)
	if !failed {
		t.Error("expected failure for no certificate")
	}
	if !strings.Contains(detail, "raw key") {
		t.Errorf("detail should mention raw key: %s", detail)
	}
}

// TestVerifyFulcioEntry_OIDCIssuerMismatch covers L1273-1275: OIDC issuer
// mismatch between the entry and the policy image.
func TestVerifyFulcioEntry_OIDCIssuerMismatch(t *testing.T) {
	img := &ImageProvenance{
		OIDCIssuer:  "https://token.actions.githubusercontent.com",
		SourceRepos: []string{"example/app"},
	}
	r := &RekorProvenance{
		HasCert:    true,
		OIDCIssuer: "https://unexpected.issuer.example.com",
		SourceRepo: "example/app",
	}
	detail, failed := verifyFulcioEntry(r, img, "example/app")
	t.Logf("detail: %s, failed: %v", detail, failed)
	if !failed {
		t.Error("expected failure for OIDC issuer mismatch")
	}
	if !strings.Contains(detail, "unexpected OIDC issuer") {
		t.Errorf("detail should mention unexpected OIDC issuer: %s", detail)
	}
}

func TestVerifyFulcioEntry_OIDCIdentitiesAllowlistMatch(t *testing.T) {
	img := &ImageProvenance{
		OIDCIssuer:     "https://token.actions.githubusercontent.com",
		OIDCIdentities: []string{"  HTTPS://github.com/example/app/.github/workflows/release.yml@refs/heads/main  "},
		SourceRepos:    []string{"example/app"},
	}
	r := &RekorProvenance{
		HasCert:       true,
		OIDCIssuer:    "https://token.actions.githubusercontent.com",
		SubjectURI:    "https://github.com/example/app/.github/workflows/release.yml@refs/heads/main",
		SourceRepo:    "example/app",
		SourceRepoURL: "https://github.com/example/app",
	}
	detail, failed := verifyFulcioEntry(r, img, "example/app")
	if failed {
		t.Fatalf("expected allowlist identity match to pass, got detail: %s", detail)
	}
}

func TestVerifyFulcioEntry_OIDCIdentitiesAllowlistMismatch(t *testing.T) {
	img := &ImageProvenance{
		OIDCIssuer:     "https://token.actions.githubusercontent.com",
		OIDCIdentities: []string{"https://github.com/example/app/.github/workflows/release.yml@refs/heads/main"},
		SourceRepos:    []string{"example/app"},
	}
	r := &RekorProvenance{
		HasCert:       true,
		OIDCIssuer:    "https://token.actions.githubusercontent.com",
		SubjectURI:    "https://github.com/example/app/.github/workflows/other.yml@refs/heads/main",
		SourceRepo:    "example/app",
		SourceRepoURL: "https://github.com/example/app",
	}
	detail, failed := verifyFulcioEntry(r, img, "example/app")
	if !failed {
		t.Fatal("expected allowlist identity mismatch to fail")
	}
	if !strings.Contains(detail, "unexpected OIDC identity") {
		t.Fatalf("detail = %q, want substring %q", detail, "unexpected OIDC identity")
	}
}

func TestE2EEKeyType(t *testing.T) {
	cases := []struct {
		name string
		key  string
		algo string
		want string
	}{
		{"empty key", "", "", ""},
		{"algo ecdsa", "abcd", "ecdsa", "ecdsa"},
		{"algo ed25519", "abcd", "ed25519", "ed25519"},
		{"algo ml-kem-768", "abcd", "ml-kem-768", "ml-kem-768"},
		{"algo secp256k1", "abcd", "secp256k1", "secp256k1"},
		{"algo unknown", "abcd", "rsa4096", "unknown"},
		{"ed25519 by length", strings.Repeat("a", 64), "", "ed25519"},
		{"ecdsa fallback short", "abcd", "", "ecdsa"},
		{"ecdsa fallback long", strings.Repeat("a", 128), "", "ecdsa"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := &RawAttestation{SigningKey: c.key, SigningAlgo: c.algo}
			if got := raw.E2EEKeyType(); got != c.want {
				t.Errorf("E2EEKeyType() = %q, want %q", got, c.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Tinfoil supply chain evaluator tests
// ---------------------------------------------------------------------------

func buildTinfoilInput(sc *TinfoilSupplyChainResult) *ReportInput {
	nonce := NewNonce()
	return &ReportInput{
		Raw: &RawAttestation{
			Verified:    true,
			Nonce:       nonce.Hex(),
			Model:       "test-model",
			TEEHardware: "amd-sev-snp",
			SigningKey:  "1d4e65f73eabcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
		Nonce:     nonce,
		TinfoilSC: sc,
	}
}

func TestEvalBuildTransparencyLog_TinfoilSetupError(t *testing.T) {
	in := buildTinfoilInput(&TinfoilSupplyChainResult{
		SigstoreErr: errors.New("no Tinfoil Sigstore repo for model \"unknown\""),
	})
	f := assertSingleFactor(t, evalBuildTransparencyLog(in), Fail)
	if !strings.Contains(f.Detail, "Tinfoil Sigstore supply chain verification failed") {
		t.Fatalf("detail = %q, want generic supply chain verification failure", f.Detail)
	}
	if strings.Contains(f.Detail, "DSSE verification failed") {
		t.Fatalf("detail = %q, should not imply DSSE verification was attempted", f.Detail)
	}
}

// TestTinfoilComponentsFailClosedOnEmptyComponents is a regression test for
// GH issue #120: with the scalar ComponentRepos fallback removed, an empty
// Components slice must be unverified (the empty loop must not make it
// verified), so a TinfoilSupplyChainResult with no components renders Fail,
// not Pass, in every Tinfoil evaluator.
func TestTinfoilComponentsFailClosedOnEmptyComponents(t *testing.T) {
	sc := &TinfoilSupplyChainResult{
		// Scalars alone must never satisfy verification now that the
		// fallback is gone.
		SigstoreVerified: true,
		SigstoreDetail:   "Sigstore DSSE verified for tinfoilsh/confidential-model-router",
	}

	if tinfoilComponentsVerified(sc) {
		t.Fatal("tinfoilComponentsVerified(empty Components) = true, want false (fail closed)")
	}
	if repo, err := tinfoilComponentVerificationErr(sc); err == nil {
		t.Fatalf("tinfoilComponentVerificationErr(empty Components) = (%q, nil), want non-nil error", repo)
	}

	in := buildTinfoilInput(sc)
	assertSingleFactor(t, evalComponentRecognition(in), Fail)
	assertSingleFactor(t, evalProviderSignerRecognition(in), Fail)
	assertSingleFactor(t, evalComponentSignatureRecognition(in), Fail)
}

// TestAllowedFailedFactors covers the accessor the proxy uses to warn about
// factors that failed without blocking. An allowed failure is otherwise
// silent, so the split between enforced and allowed failures must be exact.
func TestAllowedFailedFactors(t *testing.T) {
	r := &VerificationReport{Factors: []FactorResult{
		{Name: "enforced_fail", Status: Fail, Enforced: true},
		{Name: "allowed_fail", Status: Fail, Enforced: false},
		{Name: "allowed_pass", Status: Pass, Enforced: false},
		{Name: "not_applicable", Status: NotApplicable, Enforced: false},
		{Name: "second_allowed_fail", Status: Fail, Enforced: false},
	}}

	got := r.AllowedFailedFactors()
	want := []string{"allowed_fail", "second_allowed_fail"}
	if len(got) != len(want) {
		t.Fatalf("AllowedFailedFactors() returned %d factors, want %d: %+v", len(got), len(want), got)
	}
	for i, f := range got {
		if f.Name != want[i] {
			t.Errorf("AllowedFailedFactors()[%d] = %q, want %q", i, f.Name, want[i])
		}
	}
	// The two accessors must not overlap: an enforced failure blocks and is
	// logged by logReportBlockedFactors instead.
	for _, f := range r.BlockedFactors() {
		if !f.Enforced {
			t.Errorf("BlockedFactors() returned unenforced factor %q", f.Name)
		}
	}
}

func TestEvalSigstoreCodeVerified(t *testing.T) {
	t.Run("nil_tinfoilSC", func(t *testing.T) {
		in := buildTinfoilInput(nil)
		assertSingleFactor(t, evalSigstoreCodeVerified(in), Skip)
	})

	t.Run("sigstore_error", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreErr: errors.New("fetch failed"),
		})
		f := assertSingleFactor(t, evalSigstoreCodeVerified(in), Fail)
		if !strings.Contains(f.Detail, "fetch failed") {
			t.Errorf("detail %q should mention fetch failed", f.Detail)
		}
	})

	t.Run("not_verified", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: false,
		})
		assertSingleFactor(t, evalSigstoreCodeVerified(in), Fail)
	})

	t.Run("code_mismatch", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatchErr:     errors.New("RTMR1 mismatch"),
		})
		f := assertSingleFactor(t, evalSigstoreCodeVerified(in), Fail)
		if !strings.Contains(f.Detail, "RTMR1 mismatch") {
			t.Errorf("detail %q should mention RTMR1 mismatch", f.Detail)
		}
	})

	t.Run("verified_but_no_match", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatch:        false,
		})
		assertSingleFactor(t, evalSigstoreCodeVerified(in), Fail)
	})

	t.Run("pass", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatch:        true,
			SigstoreDetail:   "Sigstore DSSE verified for tinfoilsh/test",
		})
		f := assertSingleFactor(t, evalSigstoreCodeVerified(in), Pass)
		if !strings.Contains(f.Detail, "Sigstore DSSE verified") {
			t.Errorf("detail %q should mention verification", f.Detail)
		}
	})

	t.Run("pass_no_detail", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatch:        true,
		})
		f := assertSingleFactor(t, evalSigstoreCodeVerified(in), Pass)
		if !strings.Contains(f.Detail, "code measurements match") {
			t.Errorf("detail %q should have default text", f.Detail)
		}
	})
}

func TestEvalNVSwitchBinding(t *testing.T) {
	t.Run("nil_tinfoilSC", func(t *testing.T) {
		in := buildTinfoilInput(nil)
		assertSingleFactor(t, evalNVSwitchBinding(in), Skip)
	})

	t.Run("no_gpu_hash", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			GPUHashBound: false,
		})
		f := assertSingleFactor(t, evalNVSwitchBinding(in), Skip)
		if !strings.Contains(f.Detail, "no GPU evidence") {
			t.Errorf("detail %q should mention no GPU evidence", f.Detail)
		}
	})

	t.Run("nvswitch_bound", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			GPUHashBound:      true,
			NVSwitchHashBound: true,
		})
		assertSingleFactor(t, evalNVSwitchBinding(in), Pass)
	})

	t.Run("gpu_bound_no_nvswitch", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			GPUHashBound:      true,
			NVSwitchHashBound: false,
		})
		f := assertSingleFactor(t, evalNVSwitchBinding(in), Pass)
		if !strings.Contains(f.Detail, "not required") {
			t.Errorf("detail %q should mention not required", f.Detail)
		}
	})
}

func TestEvalCPUGPUChain_Tinfoil(t *testing.T) {
	t.Run("gpu_bound", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{GPUHashBound: true})
		assertSingleFactor(t, evalCPUGPUChain(in), Pass)
	})

	t.Run("gpu_not_bound", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{GPUHashBound: false})
		assertSingleFactor(t, evalCPUGPUChain(in), Fail)
	})

	t.Run("nil_tinfoilSC", func(t *testing.T) {
		in := buildTinfoilInput(nil)
		assertSingleFactor(t, evalCPUGPUChain(in), Fail)
	})
}

// assertNotPass fails the test if any returned factor passed.
func assertNotPass(t *testing.T, results []FactorResult) {
	t.Helper()
	if len(results) == 0 {
		t.Fatal("no factor returned")
	}
	for _, f := range results {
		if f.Status == Pass {
			t.Errorf("factor %s passed without core evidence: %s", f.Name, f.Detail)
		}
	}
}

// withCoreQuote adds a parsed core report. A provider that attests the endpoint
// running the model always has one, and the core factors that describe the
// model require it: without it the same supply chain result describes only a
// gateway. SEE: hasCoreQuote.
func withCoreQuote(in *ReportInput) *ReportInput {
	in.SEV = &SEVVerifyResult{Measurement: make([]byte, 48)}
	return in
}

func TestEvalMeasuredModelWeights_Tinfoil(t *testing.T) {
	t.Run("pass_sigstore_and_code", func(t *testing.T) {
		in := withCoreQuote(buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatch:        true,
		}))
		f := assertSingleFactor(t, evalMeasuredModelWeights(in), Pass)
		if !strings.Contains(f.Detail, "dm-verity") {
			t.Errorf("detail %q should mention dm-verity", f.Detail)
		}
	})

	t.Run("fail_no_sigstore", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: false,
		})
		assertSingleFactor(t, evalMeasuredModelWeights(in), Fail)
	})

	t.Run("fail_no_code_match", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			SigstoreVerified: true,
			CodeMatch:        false,
		})
		assertSingleFactor(t, evalMeasuredModelWeights(in), Fail)
	})
}

func TestEvalTEEMeasurement_Tinfoil(t *testing.T) {
	t.Run("code_match_pass", func(t *testing.T) {
		in := withCoreQuote(buildTinfoilInput(&TinfoilSupplyChainResult{
			CodeMatch:       true,
			CodeMatchDetail: "TDX code measurements match",
		}))
		f := assertSingleFactor(t, evalTEEMeasurement(in), Pass)
		if !strings.Contains(f.Detail, "TDX code measurements match") {
			t.Errorf("detail %q should mention code match", f.Detail)
		}
	})

	t.Run("code_match_error", func(t *testing.T) {
		in := withCoreQuote(buildTinfoilInput(&TinfoilSupplyChainResult{
			CodeMatchErr: errors.New("RTMR2 mismatch"),
		}))
		f := assertSingleFactor(t, evalTEEMeasurement(in), Fail)
		if !strings.Contains(f.Detail, "RTMR2 mismatch") {
			t.Errorf("detail %q should mention RTMR2 mismatch", f.Detail)
		}
	})
}

// A gateway-only provider supplies supply chain results that describe the
// intermediary. Core factors assert something about the endpoint that ran the
// model, so they must fail rather than borrow the gateway's evidence.
func TestCoreFactorsFailWithoutCoreQuote(t *testing.T) {
	sc := &TinfoilSupplyChainResult{
		SigstoreVerified: true,
		CodeMatch:        true,
		CodeMatchDetail:  "code measurements match",
	}

	// The property under test is that neither factor passes. A skipped factor
	// becomes a failure when it is enforced, so Skip is an acceptable outcome
	// here and Pass is not.
	t.Run("tee_measurement", func(t *testing.T) {
		assertNotPass(t, evalTEEMeasurement(buildTinfoilInput(sc)))
	})
	t.Run("measured_model_weights", func(t *testing.T) {
		assertNotPass(t, evalMeasuredModelWeights(buildTinfoilInput(sc)))
	})
}

func TestEvalTEEHardwareConfig_Tinfoil(t *testing.T) {
	t.Run("tdx_policy_pass", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			TDXPolicyDetail: "Tinfoil TDX policy: all checks pass",
		})
		f := assertSingleFactor(t, evalTEEHardwareConfig(in), Pass)
		if !strings.Contains(f.Detail, "Tinfoil TDX policy") {
			t.Errorf("detail %q should mention Tinfoil TDX policy", f.Detail)
		}
	})

	t.Run("tdx_policy_fail", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			TDXPolicyDetail: "Tinfoil TDX policy: TD_ATTRIBUTES check failed",
			TDXPolicyErr:    errors.New("TD_ATTRIBUTES mismatch"),
		})
		f := assertSingleFactor(t, evalTEEHardwareConfig(in), Fail)
		if !strings.Contains(f.Detail, "TD_ATTRIBUTES mismatch") {
			t.Errorf("detail %q should mention TD_ATTRIBUTES mismatch", f.Detail)
		}
	})
}

func TestEvalTEEBootConfig_Tinfoil(t *testing.T) {
	t.Run("hw_match", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			HWMatch: "entry-001",
		})
		// Need a TDX result for the boot config Tinfoil path.
		in.TDX = &TDXVerifyResult{}
		f := assertSingleFactor(t, evalTEEBootConfig(in), Pass)
		if !strings.Contains(f.Detail, "entry-001") {
			t.Errorf("detail %q should mention entry-001", f.Detail)
		}
	})

	t.Run("hw_match_error", func(t *testing.T) {
		in := buildTinfoilInput(&TinfoilSupplyChainResult{
			HWMatchErr: errors.New("no matching MRTD"),
		})
		in.TDX = &TDXVerifyResult{}
		f := assertSingleFactor(t, evalTEEBootConfig(in), Fail)
		if !strings.Contains(f.Detail, "no matching MRTD") {
			t.Errorf("detail %q should mention no matching MRTD", f.Detail)
		}
	})

	t.Run("sev_not_applicable", func(t *testing.T) {
		in := buildTinfoilInput(nil)
		in.SEV = &SEVVerifyResult{}
		f := assertSingleFactor(t, evalTEEBootConfig(in), NotApplicable)
		if !strings.Contains(f.Detail, "SEV-SNP") {
			t.Errorf("detail %q should mention SEV-SNP", f.Detail)
		}
	})
}

// Gateway evidence with no verification result must fail closed and must not be
// exceptable. teep verify and teep serve build reports through separate paths,
// so a verifier wired into one and not the other would otherwise produce a
// shorter report in which every remaining factor passes.
func TestBuildReport_GatewayEvidenceNeverVerified(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GatewaySEVReportBytes = []byte("router-quote-bytes")

	// Listing the factor in allow_fail must not help: it is appended after the
	// allow_fail pass and is absent from KnownFactors, so config validation
	// rejects the attempt in the first place.
	report := BuildReport(&ReportInput{
		Provider:  "tinfoil_v3_cloud",
		Model:     "test-model",
		Raw:       raw,
		Nonce:     nonce,
		AllowFail: append(append([]string{}, DefaultAllowFail...), FactorEvidenceVerified),
	})

	var found *FactorResult
	for i := range report.Factors {
		if report.Factors[i].Name == FactorEvidenceVerified {
			found = &report.Factors[i]
		}
	}
	if found == nil {
		t.Fatal("no evidence_verified factor; unverified gateway evidence went unreported")
	}
	if found.Status != Fail {
		t.Errorf("status = %v, want Fail", found.Status)
	}
	if !found.Enforced {
		t.Error("factor is not enforced; allow_fail must not reach it")
	}
	if !strings.Contains(found.Detail, "gateway_sev_report") {
		t.Errorf("detail %q should name the unverified evidence", found.Detail)
	}
	if !report.Blocked() {
		t.Error("report is not blocked; traffic would proceed on an unverified quote")
	}
}

// The same input with a verification result present must not raise it.
func TestBuildReport_GatewayEvidenceVerified(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GatewaySEVReportBytes = []byte("router-quote-bytes")

	report := BuildReport(&ReportInput{
		Provider:   "tinfoil_v3_cloud",
		Model:      "test-model",
		Raw:        raw,
		Nonce:      nonce,
		AllowFail:  DefaultAllowFail,
		GatewaySEV: &SEVVerifyResult{Measurement: make([]byte, 48)},
	})

	for _, f := range report.Factors {
		if f.Name == FactorEvidenceVerified {
			t.Fatalf("evidence_verified raised despite a verification result: %s", f.Detail)
		}
	}
}

// A gateway report that did not parse holds no launch measurement, so the
// boot config factor must not report coverage by it. The sibling gateway SEV
// evaluators all fail closed here.
func TestBuildReport_GatewaySEVBootConfigUnparseable(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GatewaySEVReportBytes = []byte("truncated")

	report := BuildReport(&ReportInput{
		Provider:   "tinfoil_v3_cloud",
		Model:      "test-model",
		Raw:        raw,
		Nonce:      nonce,
		AllowFail:  DefaultAllowFail,
		GatewaySEV: &SEVVerifyResult{ParseErr: errors.New("short report")},
	})

	f := findFactor(t, report, FactorGWBootConfig)
	if f.Status != Fail {
		t.Errorf("%s = %v (%q), want Fail on an unparseable gateway report",
			FactorGWBootConfig, f.Status, f.Detail)
	}
}

// An operator gateway allowlist pins the router image. A Sigstore predicate
// that matches a different image must not satisfy the pin.
func TestBuildReport_GatewaySEVMeasurementHonoursPolicy(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.GatewaySEVReportBytes = []byte("router-quote-bytes")

	report := BuildReport(&ReportInput{
		Provider:   "tinfoil_v3_cloud",
		Model:      "test-model",
		Raw:        raw,
		Nonce:      nonce,
		AllowFail:  DefaultAllowFail,
		GatewaySEV: &SEVVerifyResult{Measurement: make([]byte, 48)},
		GatewayPolicy: MeasurementPolicy{
			MRTDAllow: map[string]struct{}{strings.Repeat("ab", 48): {}},
		},
		TinfoilSC: &TinfoilSupplyChainResult{CodeMatch: true, CodeMatchDetail: "signed reference matched"},
	})

	f := findFactor(t, report, FactorGWMeasurement)
	if f.Status != Fail {
		t.Errorf("%s = %v (%q), want Fail: measurement is outside the operator allowlist",
			FactorGWMeasurement, f.Status, f.Detail)
	}
}

// AMD KDS is often unreachable. Verifying the router's certificate chain and
// report signature needs it, and on a gateway provider those are the gateway
// factors, not the core ones — the core pair fails for want of backend
// evidence and never reaches the network. Enforcing the gateway pair makes a
// KDS outage block the provider outright.
func TestTinfoilCloud_KDSOutageDoesNotBlock(t *testing.T) {
	nonce := NewNonce()
	raw := buildMinimalRaw(nonce, validSigningKey(t))
	raw.IntelQuote = ""
	raw.GatewaySEVReportBytes = []byte("router-quote-bytes")
	raw.GatewayNonceHex = nonce.Hex()

	kdsDown := errors.New("Get \"https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain\": dial tcp: i/o timeout")
	report := BuildReport(&ReportInput{
		Provider:  "tinfoil_v3_cloud",
		Model:     "test-model",
		Raw:       raw,
		Nonce:     nonce,
		AllowFail: TinfoilCloudDefaultAllowFail,
		GatewaySEV: &SEVVerifyResult{
			Measurement: make([]byte, 48),
			FetchErr:    kdsDown,
		},
		Inapplicable: DefaultInapplicableFactors(),
	})

	for _, name := range []string{FactorGWCertChain, FactorGWQuoteSignature} {
		f := findFactor(t, report, name)
		if f.Status != Fail {
			t.Fatalf("precondition: %s = %v, want Fail with KDS unreachable", name, f.Status)
		}
		if f.Enforced {
			t.Errorf("%s is enforced; an AMD KDS outage blocks tinfoil_v3_cloud", name)
		}
	}
	// The synthetic input leaves other factors failing for want of a Tinfoil
	// supply chain result, so this asserts the KDS pair specifically rather
	// than report.Blocked().
	for _, f := range report.Factors {
		if f.Status != Fail || !f.Enforced {
			continue
		}
		if f.Name == FactorGWCertChain || f.Name == FactorGWQuoteSignature {
			t.Errorf("%s blocks the provider on a KDS outage: %s", f.Name, f.Detail)
		}
	}
}

// FactorEvidenceVerified must stay out of KnownFactors so an operator cannot
// place it in an allow_fail list: config validation rejects unknown names.
func TestEvidenceVerifiedIsNotAllowlistable(t *testing.T) {
	if slices.Contains(KnownFactors, FactorEvidenceVerified) {
		t.Error("FactorEvidenceVerified is in KnownFactors; allow_fail would accept it")
	}
}

// ---------------------------------------------------------------------------
// evalACIKeyCustody tests (Venice ACI/1)
// ---------------------------------------------------------------------------

func TestEvalACIKeyCustody(t *testing.T) {
	t.Run("not_applicable_dstack", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatDstack},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), NotApplicable)
	})

	t.Run("fail_nil_result", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_error", func(t *testing.T) {
		in := &ReportInput{
			Raw:       &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{Err: errors.New("test error")},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_digest_mismatch", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:  false,
				SigningKeyInKeyset: true,
				CustodyChainValid:  true,
				Detail:             "keyset digest mismatch",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_signing_key_not_in_keyset", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:  true,
				SigningKeyInKeyset: false,
				CustodyChainValid:  true,
				Detail:             "signing key is not in the keyset e2ee_public_keys",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_custody_chain_invalid", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:    true,
				SigningKeyInKeyset:   true,
				CustodyChainValid:    false,
				GatewayIdentityValid: false,
				KeysetNotExpired:     true,
				Detail:               "key custody: recovered KMS root is not accepted",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_gateway_identity_invalid", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:    true,
				SigningKeyInKeyset:   true,
				CustodyChainValid:    true,
				GatewayIdentityValid: false,
				KeysetNotExpired:     true,
				Detail:               "keyset subject does not name the accepted app id",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("fail_expired", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:    true,
				SigningKeyInKeyset:   true,
				CustodyChainValid:    true,
				GatewayIdentityValid: true,
				KeysetNotExpired:     false,
				Detail:               "keyset expired",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Fail)
	})

	t.Run("pass", func(t *testing.T) {
		in := &ReportInput{
			Raw: &RawAttestation{BackendFormat: FormatACI1},
			ACIKeyset: &ACIKeysetResult{
				KeysetDigestMatch:    true,
				SigningKeyInKeyset:   true,
				CustodyChainValid:    true,
				GatewayIdentityValid: true,
				KeysetNotExpired:     true,
				Detail:               "all checks passed",
			},
		}
		assertSingleFactor(t, evalACIKeyCustody(in), Pass)
	})
}

// ---------------------------------------------------------------------------
// Venice ACI/1 gateway report tests
// ---------------------------------------------------------------------------

// aciGatewayRaw builds a minimal ACI/1 RawAttestation with gateway evidence,
// as aci.Parse produces it: quote and event log in the Gateway fields,
// core quote fields empty, TEEHardware cleared.
func aciGatewayRaw(nonce Nonce, signingKey string) *RawAttestation {
	return &RawAttestation{
		BackendFormat:     FormatACI1,
		Verified:          true,
		Nonce:             nonce.Hex(),
		Model:             "test-model",
		TEEProvider:       "phala",
		SigningKey:        signingKey,
		GatewayIntelQuote: "dGVzdA==", // base64("test") — not a real quote
		GatewayNonceHex:   nonce.Hex(),
	}
}

// TestBuildReport_ACIGatewayEvidence: an ACI/1 report retargets E2EE
// authorization to the gateway REPORTDATA factor, renders the compose and
// Sigstore supply-chain gaps as Fail (never Skip or NotApplicable), and
// includes the gateway tier.
func TestBuildReport_ACIGatewayEvidence(t *testing.T) {
	nonce := NewNonce()
	raw := aciGatewayRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{
		Provider:              "venice",
		Model:                 "test-model",
		Raw:                   raw,
		Nonce:                 nonce,
		AllowFail:             DefaultAllowFail,
		GatewayTDX:            &TDXVerifyResult{TeeTCBSVN: make([]byte, 16)},
		GatewayNonceHex:       nonce.Hex(),
		GatewayNonce:          nonce,
		E2EEKeyBoundByGateway: true,
	})

	if report.E2EEBindingFactor != FactorGWReportData {
		t.Errorf("E2EEBindingFactor = %q, want %q", report.E2EEBindingFactor, FactorGWReportData)
	}
	byName := map[string]FactorResult{}
	for _, f := range report.Factors {
		byName[f.Name] = f
	}
	for factorName, wantDetail := range map[string]string{
		FactorComposeBinding: "ACI/1 publishes no compose manifest",
		FactorSigstoreVerify: "ACI/1 publishes no image digests",
	} {
		f, ok := byName[factorName]
		if !ok {
			t.Fatalf("factor %s missing from report", factorName)
		}
		if f.Status != Fail {
			t.Errorf("%s status = %s, want Fail — the gap must stay visible", factorName, f.Status)
		}
		if !strings.Contains(f.Detail, wantDetail) {
			t.Errorf("%s detail = %q, want it to contain %q", factorName, f.Detail, wantDetail)
		}
	}
	if _, ok := byName[FactorGWReportData]; !ok {
		t.Error("gateway tier missing: no gateway_tee_reportdata_binding factor")
	}
}

// TestBuildReport_ACIEmptyQuoteFailsClosed: an ACI/1 report with no gateway
// TDX result (as an empty evidence.quote would produce if the parser did not
// already reject it) must trip the non-suppressible evidence_verified
// failure — the waived core factors must never stand alone.
func TestBuildReport_ACIEmptyQuoteFailsClosed(t *testing.T) {
	nonce := NewNonce()
	raw := &RawAttestation{
		BackendFormat: FormatACI1,
		Verified:      true,
		Nonce:         nonce.Hex(),
		Model:         "test-model",
		SigningKey:    validSigningKey(t),
		// No GatewayIntelQuote: the empty-quote case.
	}
	report := BuildReport(&ReportInput{
		Provider:  "venice",
		Model:     "test-model",
		Raw:       raw,
		Nonce:     nonce,
		AllowFail: KnownFactors, // waive everything waivable
	})
	for _, f := range report.Factors {
		if f.Name == FactorEvidenceVerified {
			if f.Status != Fail || !f.Enforced {
				t.Errorf("evidence_verified: status=%s enforced=%v, want enforced Fail", f.Status, f.Enforced)
			}
			return
		}
	}
	t.Error("evidence_verified factor missing: an ACI/1 report without a gateway quote did not fail closed")
}

// TestBuildReport_ACIGatewayUnverifiedFailsClosed: gateway evidence supplied
// without a GatewayTDX result must trip the non-suppressible
// evidence_verified failure.
func TestBuildReport_ACIGatewayUnverifiedFailsClosed(t *testing.T) {
	nonce := NewNonce()
	raw := aciGatewayRaw(nonce, validSigningKey(t))
	report := BuildReport(&ReportInput{
		Provider:  "venice",
		Model:     "test-model",
		Raw:       raw,
		Nonce:     nonce,
		AllowFail: KnownFactors, // waive everything waivable; evidence_verified must still block
	})

	for _, f := range report.Factors {
		if f.Name == FactorEvidenceVerified {
			if f.Status != Fail || !f.Enforced {
				t.Errorf("evidence_verified: status=%s enforced=%v, want enforced Fail", f.Status, f.Enforced)
			}
			return
		}
	}
	t.Error("evidence_verified factor missing: unverified gateway evidence did not fail closed")
}

// A launcher digest without a Rekor entry fails sigstore_verification for
// both NEAR providers, and the failure is reported, not enforced. The newer
// DeepSeek-V4.1-Flash-1017 and -abliterated composes pin the platform manifest,
// while the logged attestation names the index. Older captured GLM composes
// pin the index directly and do not require this exception.
func TestNearSigstoreVerificationAllowed(t *testing.T) {
	for _, tc := range []struct {
		provider  string
		allowFail []string
	}{
		{"neardirect", NeardirectDefaultAllowFail},
		{"nearcloud", NearcloudDefaultAllowFail},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			report := BuildReport(&ReportInput{
				Provider:  tc.provider,
				Model:     "test-model",
				Raw:       &RawAttestation{},
				Nonce:     NewNonce(),
				AllowFail: tc.allowFail,
				Sigstore:  []SigstoreResult{{Digest: "079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085", Status: 404}},
			})
			f := findFactor(t, report, FactorSigstoreVerify)
			if f.Status != Fail || f.Enforced {
				t.Errorf("%s sigstore_verification: status %s, enforced %v; want a failure that is not enforced", tc.provider, f.Status, f.Enforced)
			}
		})
	}
}

// blocksOn reports whether the named factor is one of the enforced failures
// that block the report.
func blocksOn(report *VerificationReport, name string) bool {
	return slices.ContainsFunc(report.BlockedFactors(), func(f FactorResult) bool { return f.Name == name })
}

// A gateway MRTD that is not in the gateway measurement allowlist fails
// gateway_tee_measurement. NEAR Cloud and the Venice ACI/1 format report the
// failure and do not block on it. A list without the allowance blocks.
func TestGatewayMeasurementAllowed(t *testing.T) {
	build := func(provider string, allowFail []string) *VerificationReport {
		return BuildReport(&ReportInput{
			Provider:   provider,
			Model:      "test-model",
			Raw:        &RawAttestation{},
			Nonce:      NewNonce(),
			AllowFail:  allowFail,
			GatewayTDX: &TDXVerifyResult{MRTD: make([]byte, 48)},
			GatewayPolicy: MeasurementPolicy{
				MRTDAllow: map[string]struct{}{strings.Repeat("ab", 48): {}},
			},
		})
	}
	for _, tc := range []struct {
		provider  string
		allowFail []string
	}{
		{"nearcloud", NearcloudDefaultAllowFail},
		{"venice", VeniceACIDefaultAllowFail},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			if !slices.Contains(tc.allowFail, FactorGWMeasurement) {
				t.Fatalf("%s default allow_fail does not contain %s", tc.provider, FactorGWMeasurement)
			}
			report := build(tc.provider, tc.allowFail)
			f := findFactor(t, report, FactorGWMeasurement)
			if f.Status != Fail || f.Enforced {
				t.Errorf("%s gateway_tee_measurement: status %s, enforced %v; want a failure that is not enforced", tc.provider, f.Status, f.Enforced)
			}
			if blocksOn(report, FactorGWMeasurement) {
				t.Errorf("%s: gateway_tee_measurement blocks the report", tc.provider)
			}
		})
	}
	if !blocksOn(build("tinfoil_v3_cloud", TinfoilCloudDefaultAllowFail), FactorGWMeasurement) {
		t.Error("tinfoil_v3_cloud: a gateway_tee_measurement failure does not block the report")
	}
}

// A model MRTD that is not in the measurement allowlist fails tee_measurement.
// NEAR Direct and NEAR Cloud report the failure and do not block on it. A list
// without the allowance blocks.
func TestNearTEEMeasurementAllowed(t *testing.T) {
	build := func(provider string, allowFail []string) *VerificationReport {
		return BuildReport(&ReportInput{
			Provider:  provider,
			Model:     "test-model",
			Raw:       &RawAttestation{},
			Nonce:     NewNonce(),
			AllowFail: allowFail,
			TDX:       &TDXVerifyResult{MRTD: make([]byte, 48)},
			Policy: MeasurementPolicy{
				MRTDAllow: map[string]struct{}{strings.Repeat("ab", 48): {}},
			},
		})
	}
	for _, tc := range []struct {
		provider  string
		allowFail []string
	}{
		{"neardirect", NeardirectDefaultAllowFail},
		{"nearcloud", NearcloudDefaultAllowFail},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			if !slices.Contains(tc.allowFail, FactorTEEMeasurement) {
				t.Fatalf("%s default allow_fail does not contain %s", tc.provider, FactorTEEMeasurement)
			}
			report := build(tc.provider, tc.allowFail)
			f := findFactor(t, report, FactorTEEMeasurement)
			if f.Status != Fail || f.Enforced {
				t.Errorf("%s tee_measurement: status %s, enforced %v; want a failure that is not enforced", tc.provider, f.Status, f.Enforced)
			}
			if blocksOn(report, FactorTEEMeasurement) {
				t.Errorf("%s: tee_measurement blocks the report", tc.provider)
			}
		})
	}
	if !blocksOn(build("chutes", ChutesDefaultAllowFail), FactorTEEMeasurement) {
		t.Error("chutes: a tee_measurement failure does not block the report")
	}
}

// A launcher digest without a Rekor entry fails sigstore_verification. The
// Venice dstack format reports the failure and does not block on it. The
// global default list has no such allowance and blocks.
func TestVeniceSigstoreVerificationAllowed(t *testing.T) {
	build := func(allowFail []string) *VerificationReport {
		return BuildReport(&ReportInput{
			Provider:  "venice",
			Model:     "test-model",
			Raw:       &RawAttestation{},
			Nonce:     NewNonce(),
			AllowFail: allowFail,
			Sigstore:  []SigstoreResult{{Digest: "079a14b41deb11e0e27f9b69648e8b3d89bd6fb9ccf6071643b8f447fa415085", Status: 404}},
		})
	}
	want := append(slices.Clone(DefaultAllowFail), FactorSigstoreVerify)
	if !slices.Equal(VeniceDefaultAllowFail, want) {
		t.Fatalf("VeniceDefaultAllowFail = %v, want DefaultAllowFail and %s", VeniceDefaultAllowFail, FactorSigstoreVerify)
	}
	report := build(VeniceDefaultAllowFail)
	f := findFactor(t, report, FactorSigstoreVerify)
	if f.Status != Fail || f.Enforced {
		t.Errorf("venice sigstore_verification: status %s, enforced %v; want a failure that is not enforced", f.Status, f.Enforced)
	}
	if blocksOn(report, FactorSigstoreVerify) {
		t.Error("venice: sigstore_verification blocks the report")
	}
	if !blocksOn(build(DefaultAllowFail), FactorSigstoreVerify) {
		t.Error("global default: a sigstore_verification failure does not block the report")
	}
}

func TestBuildReport_RequireGatewayAttestationBlocksMissingGateway(t *testing.T) {
	report := BuildReport(&ReportInput{
		Provider:                  "nearcloud",
		Model:                     "test-model",
		Raw:                       &RawAttestation{BackendFormat: FormatNear},
		Nonce:                     NewNonce(),
		AllowFail:                 KnownFactors,
		RequireGatewayAttestation: true,
	})
	if !report.Blocked() {
		t.Fatal("report with RequireGatewayAttestation and no gateway result was not blocked")
	}
	f := findFactor(t, report, FactorEvidenceVerified)
	if f.Status != Fail || !f.Enforced || !strings.Contains(f.Detail, "gateway_attestation_quote") {
		t.Fatalf("evidence_verified = %+v, want enforced Fail mentioning gateway_attestation_quote", f)
	}
}

func testInventory(repos map[string]string) ComposeInventory {
	inv := ComposeInventory{Batches: []ImageBatch{{Repositories: repos}}}
	for digest, repo := range repos {
		inv.Images = append(inv.Images, ComposeImage{Repository: repo, Digest: digest})
	}
	return inv
}

func testTierInventory(model, gateway []string) ComposeInventory {
	var inv ComposeInventory
	for _, repo := range model {
		inv.Images = append(inv.Images, ComposeImage{Repository: repo})
	}
	for _, repo := range gateway {
		inv.Images = append(inv.Images, ComposeImage{Repository: repo, Gateway: true})
	}
	return inv
}
