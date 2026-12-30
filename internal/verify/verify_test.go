package verify

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	provpkg "github.com/13rac1/teep/internal/provider"
)

// --------------------------------------------------------------------------
// FormatReport tests
// --------------------------------------------------------------------------

// buildVerifyTestReport constructs a VerificationReport with test factors.
func buildVerifyTestReport(provider, model string) *attestation.VerificationReport {
	factors := []attestation.FactorResult{
		// Tier 1
		{Name: "nonce_match", Status: attestation.Pass, Detail: "Nonce matches (64 hex chars)", Enforced: true, Tier: attestation.TierCore},
		{Name: "tee_quote_present", Status: attestation.Pass, Detail: "TDX quote present (1247 base64 chars)", Tier: attestation.TierCore},
		{Name: "tee_quote_structure", Status: attestation.Pass, Detail: "Valid QuoteV4 structure", Tier: attestation.TierCore},
		{Name: "tee_cert_chain", Status: attestation.Pass, Detail: "cert chain valid (Intel root CA)", Tier: attestation.TierCore},
		{Name: "tee_quote_signature", Status: attestation.Pass, Detail: "Quote signature verified", Tier: attestation.TierCore},
		{Name: "tee_debug_disabled", Status: attestation.Pass, Detail: "Debug bit is 0", Enforced: true, Tier: attestation.TierCore},
		{Name: "signing_key_present", Status: attestation.Pass, Detail: "enclave pubkey present (04a3b2...)", Enforced: true, Tier: attestation.TierCore},
		// Tier 2
		{Name: "tee_reportdata_binding", Status: attestation.Pass, Detail: "REPORTDATA binds signing key + nonce", Enforced: true, Tier: attestation.TierBinding},
		{Name: "intel_pcs_collateral", Status: attestation.Skip, Detail: "Quote age not determinable", Tier: attestation.TierBinding},
		{Name: "tee_tcb_current", Status: attestation.Pass, Detail: "TCB is UpToDate per Intel PCS", Tier: attestation.TierBinding},
		{Name: "nvidia_payload_present", Status: attestation.Pass, Detail: "NVIDIA payload present (512 chars)", Tier: attestation.TierBinding},
		{Name: "nvidia_signature", Status: attestation.Pass, Detail: "JWT signature valid (RS256)", Tier: attestation.TierBinding},
		{Name: "nvidia_claims", Status: attestation.Pass, Detail: "Claims valid", Tier: attestation.TierBinding},
		{Name: "nvidia_nonce_client_bound", Status: attestation.Skip, Detail: "nonce not found in NVIDIA payload", Tier: attestation.TierBinding},
		{Name: "nvidia_nras_verified", Status: attestation.Skip, Detail: "offline mode; NRAS skipped", Tier: attestation.TierBinding},
		{Name: "e2ee_capable", Status: attestation.Pass, Detail: "E2EE key exchange possible", Tier: attestation.TierBinding},
		// Tier 3
		{Name: "tls_key_binding", Status: attestation.Fail, Detail: "no TLS key in attestation", Tier: attestation.TierSupplyChain},
		{Name: "cpu_gpu_chain", Status: attestation.Fail, Detail: "CPU-GPU attestation not bound", Tier: attestation.TierSupplyChain},
		{Name: "measured_model_weights", Status: attestation.Fail, Detail: "no model weight hashes", Tier: attestation.TierSupplyChain},
		{Name: "build_transparency_log", Status: attestation.Fail, Detail: "no build transparency log", Tier: attestation.TierSupplyChain},
		{Name: "cpu_id_registry", Status: attestation.Fail, Detail: "no CPU ID registry check", Tier: attestation.TierSupplyChain},
	}

	passed, failed, skipped, notApplicable := 0, 0, 0, 0
	enforcedFailed, allowedFailed := 0, 0
	for _, f := range factors {
		switch f.Status {
		case attestation.Pass:
			passed++
		case attestation.Fail:
			failed++
			if f.Enforced {
				enforcedFailed++
			} else {
				allowedFailed++
			}
		case attestation.Skip:
			skipped++
		case attestation.NotApplicable:
			notApplicable++
		}
	}

	return &attestation.VerificationReport{
		Provider:           provider,
		Model:              model,
		Timestamp:          time.Date(2026, 3, 18, 12, 0, 0, 0, time.UTC),
		Factors:            factors,
		Passed:             passed,
		Failed:             failed,
		Skipped:            skipped,
		NotApplicableCount: notApplicable,
		EnforcedFailed:     enforcedFailed,
		AllowedFailed:      allowedFailed,
	}
}

func TestFormatReport_Header(t *testing.T) {
	r := buildVerifyTestReport("venice", "e2ee-qwen3")
	out := FormatReport(r)

	if !strings.Contains(out, "Attestation Report: venice / e2ee-qwen3") {
		t.Errorf("header not found; output:\n%s", out)
	}
}

func TestFormatReport_Separator(t *testing.T) {
	r := buildVerifyTestReport("venice", "e2ee-qwen3")
	out := FormatReport(r)

	if !strings.Contains(out, "\u2550\u2550\u2550") {
		t.Errorf("separator line not found; output:\n%s", out)
	}
}

func TestFormatReport_TierLabels(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	for _, label := range []string{
		"Tier 1: Core Attestation",
		"Tier 2: Binding & Crypto",
		"Tier 3: Supply Chain & Channel Integrity",
	} {
		if !strings.Contains(out, label) {
			t.Errorf("tier label %q not found; output:\n%s", label, out)
		}
	}
}

func TestFormatReport_StatusIcons(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	if !strings.Contains(out, "\u2713") { // ✓ pass
		t.Error("pass icon ✓ not found in output")
	}
	if !strings.Contains(out, "\u2717") { // ✗ fail
		t.Error("fail icon ✗ not found in output")
	}
	if !strings.Contains(out, "- ") { // - skip (hyphen followed by space)
		t.Error("skip icon - not found in output")
	}
}

func TestFormatReport_EnforcedTag(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	if !strings.Contains(out, "[ENFORCED]") {
		t.Errorf("[ENFORCED] tag not found; output:\n%s", out)
	}
	if !strings.Contains(out, "[ALLOWED]") {
		t.Errorf("[ALLOWED] tag not found; output:\n%s", out)
	}
}

func TestFormatReport_ScoreLine(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	if !strings.Contains(out, "Score:") {
		t.Errorf("Score line not found; output:\n%s", out)
	}
	if !strings.Contains(out, "13/21 passed") {
		t.Errorf("expected '13/21 passed' in score line; output:\n%s", out)
	}
	if !strings.Contains(out, "3 skipped") {
		t.Errorf("expected '3 skipped' in score line; output:\n%s", out)
	}
	if !strings.Contains(out, "5 failed") {
		t.Errorf("expected '5 failed' in score line; output:\n%s", out)
	}
	if !strings.Contains(out, "0 enforced, 5 allowed") {
		t.Errorf("expected '0 enforced, 5 allowed' in score line; output:\n%s", out)
	}
}

func TestFormatReport_FactorNamesPresent(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	for _, name := range []string{
		"nonce_match",
		"tee_quote_present",
		"tee_reportdata_binding",
		"tls_key_binding",
		"cpu_id_registry",
	} {
		if !strings.Contains(out, name) {
			t.Errorf("factor name %q not found in output:\n%s", name, out)
		}
	}
}

func TestFormatReport_LongFactorDetailsAlign(t *testing.T) {
	r := &attestation.VerificationReport{
		Provider:  "tinfoil_v3_direct",
		Model:     "gemma4-31b",
		Timestamp: time.Now(),
		Factors: []attestation.FactorResult{
			{
				Name:     attestation.FactorProviderSigner,
				Status:   attestation.Pass,
				Detail:   "provider signer accepted",
				Enforced: true,
				Tier:     attestation.TierSupplyChain,
			},
			{
				Name:     attestation.FactorComponentSignature,
				Status:   attestation.Pass,
				Detail:   "component signature accepted",
				Enforced: true,
				Tier:     attestation.TierSupplyChain,
			},
		},
		Passed: 2,
	}
	out := FormatReport(r)

	providerLine := reportLineContaining(t, out, attestation.FactorProviderSigner)
	componentLine := reportLineContaining(t, out, attestation.FactorComponentSignature)
	providerDetailCol := strings.Index(providerLine, "provider signer accepted")
	componentDetailCol := strings.Index(componentLine, "component signature accepted")
	if providerDetailCol < 0 || componentDetailCol < 0 {
		t.Fatalf("detail missing from formatted lines:\n%s\n%s", providerLine, componentLine)
	}
	if providerDetailCol != componentDetailCol {
		t.Fatalf("detail columns differ: provider=%d component=%d\n%s\n%s",
			providerDetailCol, componentDetailCol, providerLine, componentLine)
	}
}

func reportLineContaining(t *testing.T, report, substr string) string {
	t.Helper()
	for line := range strings.SplitSeq(report, "\n") {
		if strings.Contains(line, substr) {
			return line
		}
	}
	t.Fatalf("line containing %q not found in report:\n%s", substr, report)
	return ""
}

func TestFormatReport_EmptyReport(t *testing.T) {
	r := &attestation.VerificationReport{
		Provider:  "test",
		Model:     "test-model",
		Timestamp: time.Now(),
	}
	out := FormatReport(r)

	if !strings.Contains(out, "Attestation Report: test / test-model") {
		t.Errorf("header missing from empty report output:\n%s", out)
	}
	if !strings.Contains(out, "Score: 0/0") {
		t.Errorf("score line for empty report should read '0/0'; output:\n%s", out)
	}
	if strings.Contains(out, "enforced") {
		t.Errorf("score line should omit breakdown when no failures; output:\n%s", out)
	}
}

func TestFormatReport_ScoreLineWithEnforcedFailures(t *testing.T) {
	r := &attestation.VerificationReport{
		Provider:  "test",
		Model:     "m",
		Timestamp: time.Now(),
		Factors: []attestation.FactorResult{
			{Name: "a", Status: attestation.Pass, Tier: attestation.TierCore},
			{Name: "b", Status: attestation.Fail, Enforced: true, Tier: attestation.TierCore},
			{Name: "c", Status: attestation.Fail, Enforced: false, Tier: attestation.TierSupplyChain},
		},
		Passed: 1, Failed: 2, EnforcedFailed: 1, AllowedFailed: 1,
	}
	out := FormatReport(r)
	if !strings.Contains(out, "1 enforced, 1 allowed") {
		t.Errorf("expected '1 enforced, 1 allowed'; output:\n%s", out)
	}
}

func TestFormatReport_FooterHint(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)
	if !strings.Contains(out, "teep help") {
		t.Errorf("footer hint not found; output:\n%s", out)
	}
}

func TestFormatReport_SeparatorLength(t *testing.T) {
	r := buildVerifyTestReport("venice", "some-model")
	out := FormatReport(r)

	lines := strings.Split(out, "\n")
	if len(lines) < 2 {
		t.Fatalf("output too short to have a separator line: %q", out)
	}

	header := lines[0]
	separator := lines[1]

	headerRunes := []rune(header)
	sepRunes := []rune(separator)

	if len(headerRunes) != len(sepRunes) {
		t.Errorf("separator rune length %d != header rune length %d",
			len(sepRunes), len(headerRunes))
	}
}

func TestFormatReport_MetadataBlock(t *testing.T) {
	r := buildVerifyTestReport("venice", "e2ee-qwen3")
	r.Metadata = map[string]string{
		"hardware":     "intel-tdx",
		"upstream":     "Qwen/Qwen3.5-122B-A10B",
		"app":          "dstack-nvidia-0.5.5",
		"compose_hash": "242a6272abcdef0123456789",
		"nonce_source": "client",
		"candidates":   "1/6 evaluated",
		"event_log":    "30 entries",
	}
	out := FormatReport(r)

	for _, want := range []string{
		"Hardware:",
		"intel-tdx",
		"Upstream:",
		"Qwen/Qwen3.5-122B-A10B",
		"App:",
		"dstack-nvidia-0.5.5",
		"Compose hash:",
		"242a6272abcdef01...",
		"Nonce source:",
		"client",
		"Candidates:",
		"1/6 evaluated",
		"Event log:",
		"30 entries",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metadata %q not found in output:\n%s", want, out)
		}
	}

	metaIdx := strings.Index(out, "Hardware:")
	tier1Idx := strings.Index(out, "Tier 1:")
	if metaIdx < 0 || tier1Idx < 0 || metaIdx > tier1Idx {
		t.Errorf("metadata should appear before Tier 1; meta=%d, tier1=%d", metaIdx, tier1Idx)
	}
}

func TestFormatReport_NoMetadataBlock(t *testing.T) {
	r := buildVerifyTestReport("neardirect", "some-model")
	out := FormatReport(r)

	if strings.Contains(out, "Hardware:") {
		t.Errorf("metadata block should not appear for empty metadata; output:\n%s", out)
	}
}

func TestStatusIcon(t *testing.T) {
	tests := []struct {
		status attestation.Status
		want   string
	}{
		{attestation.Pass, "\u2713"},
		{attestation.Fail, "\u2717"},
		{attestation.Skip, "-"},
		{attestation.NotApplicable, "\u2014"},
		{attestation.Status(99), "?"},
	}
	for _, tc := range tests {
		got := statusIcon(tc.status)
		if got != tc.want {
			t.Errorf("statusIcon(%v): got %q, want %q", tc.status, got, tc.want)
		}
	}
}

// --------------------------------------------------------------------------
// CompareReports / PrintReportDiff
// --------------------------------------------------------------------------

// captureStderr redirects os.Stderr for the duration of fn and returns what was written.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = old; r.Close() })
	fn()
	w.Close()
	os.Stderr = old
	var buf strings.Builder
	if _, err := io.Copy(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestCompareReports_Match(t *testing.T) {
	report := "line1\nline2\nline3"
	if err := CompareReports(report, report); err != nil {
		t.Errorf("CompareReports with identical strings should return nil, got %v", err)
	}
}

func TestCompareReports_Mismatch(t *testing.T) {
	a := "line1\nline2"
	b := "line1\nchanged"
	err := CompareReports(a, b)
	if err == nil {
		t.Fatal("CompareReports should return error on mismatch")
	}
	if !strings.Contains(err.Error(), "differs") {
		t.Errorf("error = %q, should mention 'differs'", err)
	}
}

func TestPrintReportDiff_IdenticalProducesNoOutput(t *testing.T) {
	out := captureStderr(t, func() { PrintReportDiff("same\nlines", "same\nlines") })
	if out != "" {
		t.Errorf("identical strings should produce no diff output, got %q", out)
	}
}

func TestPrintReportDiff_ShowsChangedLines(t *testing.T) {
	out := captureStderr(t, func() { PrintReportDiff("aaa\nbbb\nccc", "aaa\nBBB\nccc") })
	if !strings.Contains(out, "- bbb") {
		t.Errorf("diff should show removed line '- bbb', got %q", out)
	}
	if !strings.Contains(out, "+ BBB") {
		t.Errorf("diff should show added line '+ BBB', got %q", out)
	}
}

func TestPrintReportDiff_DifferentLengths(t *testing.T) {
	out := captureStderr(t, func() { PrintReportDiff("a\nb", "a\nb\nc") })
	if !strings.Contains(out, "+ c") {
		t.Errorf("diff should show added line '+ c', got %q", out)
	}
}

func TestRun_EmptyRaw_NoTDX(t *testing.T) {
	// Missing evidence must fail before the caller can publish a report.
	cfg := &config.Config{
		Providers: map[string]*config.Provider{
			"venice": {Name: "venice", BaseURL: "https://test", Routes: []config.VeniceRoute{{Model: "test-model", Upstream: "test/model", Protocol: "v1", Format: attestation.FormatDstack}}, APIKey: ""},
		},
	}
	cp := cfg.Providers["venice"]

	// Use a mock attester that returns minimal raw attestation.
	replayClient := &http.Client{Transport: minimalAttestTransport{}}

	report, err := Run(context.Background(), &Options{
		Config:       cfg,
		Provider:     cp,
		ProviderName: "venice",
		ModelName:    "test-model",
		Offline:      true,
		Client:       replayClient,
		Nonce:        attestation.NewNonce(),
		CapturedE2EE: &attestation.E2EETestResult{Detail: "skipped in test"},
	})
	if err == nil || report != nil || !strings.Contains(err.Error(), "missing required dstack evidence") {
		t.Fatalf("empty evidence did not fail before verification: %v", err)
	}
}

func TestRun_EmptyRaw_WithCapture(t *testing.T) {
	// Exercises the capture-save and verifyCapture (self-check) code paths.
	cfg := &config.Config{
		Providers: map[string]*config.Provider{
			"venice": {Name: "venice", BaseURL: "https://test", Routes: []config.VeniceRoute{{Model: "test-model", Upstream: "test/model", Protocol: "v1", Format: attestation.FormatDstack}}, APIKey: ""},
		},
	}
	cp := cfg.Providers["venice"]

	replayClient := &http.Client{Transport: minimalAttestTransport{}}

	captureDir := t.TempDir()
	report, err := Run(context.Background(), &Options{
		Config:       cfg,
		Provider:     cp,
		ProviderName: "venice",
		ModelName:    "test-model",
		Offline:      false,
		Client:       replayClient,
		Nonce:        attestation.NewNonce(),
		CapturedE2EE: &attestation.E2EETestResult{Detail: "skipped in test"},
		CaptureDir:   captureDir,
	})
	if err == nil || report != nil || !strings.Contains(err.Error(), "missing required dstack evidence") {
		t.Fatalf("empty evidence did not fail before verification: %v", err)
	}
}

// minimalAttestTransport serves a minimal Venice attestation JSON response.
type minimalAttestTransport struct{}

func (minimalAttestTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	body := `{"model":"test-model","intel_quote":"","signing_key":""}`
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}, nil
}

// --------------------------------------------------------------------------
// Replay error paths
// --------------------------------------------------------------------------

func TestReplay_BadDir(t *testing.T) {
	ctx := context.Background()
	_, err := Replay(ctx, "/no/such/directory/for/testing", func(_ string) (*config.Config, *config.Provider, error) {
		return nil, nil, nil
	})
	if err == nil {
		t.Fatal("expected error for non-existent capture dir")
	}
	if !strings.Contains(err.Error(), "load capture") {
		t.Errorf("error = %q, should mention 'load capture'", err)
	}
}

func TestReplay_InvalidNonce(t *testing.T) {
	dir := t.TempDir()
	manifest := `{"provider":"test","model":"m","nonce_hex":"not-valid-hex","captured_at":"2026-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	ctx := context.Background()
	_, err := Replay(ctx, dir, func(_ string) (*config.Config, *config.Provider, error) {
		return nil, nil, nil
	})
	if err == nil {
		t.Fatal("expected error for invalid nonce in manifest")
	}
	if !strings.Contains(err.Error(), "invalid nonce") {
		t.Errorf("error = %q, should mention 'invalid nonce'", err)
	}
}

func TestReplay_CfgLoaderError(t *testing.T) {
	dir := t.TempDir()
	nonce := attestation.NewNonce()
	manifest := fmt.Sprintf(`{"provider":"test","model":"m","nonce_hex":%q,"captured_at":"2026-01-01T00:00:00Z"}`, nonce.Hex())
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	ctx := context.Background()
	_, err := Replay(ctx, dir, func(_ string) (*config.Config, *config.Provider, error) {
		return nil, nil, errors.New("config load error")
	})
	if err == nil {
		t.Fatal("expected error from cfgLoader")
	}
	if !strings.Contains(err.Error(), "load config for replay") {
		t.Errorf("error = %q, should mention 'load config for replay'", err)
	}
}

// --------------------------------------------------------------------------
// Capture-on-failure: Run saves the capture dir even when fetch errors
// --------------------------------------------------------------------------

// failTransport always returns a network error.
type failTransport struct{ err error }

func (f failTransport) RoundTrip(_ *http.Request) (*http.Response, error) { return nil, f.err }

func TestRun_CaptureOnFetchError(t *testing.T) {
	cfg := &config.Config{
		Providers: map[string]*config.Provider{
			"venice": {Name: "venice", BaseURL: "https://test", Routes: []config.VeniceRoute{{Model: "test-model", Upstream: "test/model", Protocol: "v1", Format: attestation.FormatDstack}}, APIKey: ""},
		},
	}
	cp := cfg.Providers["venice"]

	captureDir := t.TempDir()
	report, err := Run(context.Background(), &Options{
		Config:       cfg,
		Provider:     cp,
		ProviderName: "venice",
		ModelName:    "test-model",
		Offline:      true,
		Client:       &http.Client{Transport: failTransport{err: errors.New("connection refused")}},
		Nonce:        attestation.NewNonce(),
		CaptureDir:   captureDir,
	})
	if err == nil {
		t.Fatal("expected error from failing transport")
	}
	if report != nil {
		t.Error("expected nil report on error")
	}
	t.Logf("Run error: %v", err)

	// Capture directory must be created despite the failure.
	subdirs, readErr := os.ReadDir(captureDir)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(subdirs) == 0 {
		t.Fatal("expected capture subdirectory to be created on fetch failure")
	}
	subdir := filepath.Join(captureDir, subdirs[0].Name())
	t.Logf("capture subdir: %s", subdir)

	// Manifest must record the error.
	m, _, loadErr := capture.Load(subdir)
	if loadErr != nil {
		t.Fatalf("capture.Load: %v", loadErr)
	}
	t.Logf("manifest.Error: %q", m.Error)
	if m.Error == "" {
		t.Error("manifest.Error should be non-empty on fetch failure")
	}
	if !strings.Contains(m.Error, "fetch attestation") {
		t.Errorf("manifest.Error = %q, want mention of 'fetch attestation'", m.Error)
	}
}

func TestNearV4CaptureAndReplayValidation(t *testing.T) {
	v4Provider := func(e2eeOn bool) (*provpkg.Provider, *config.Provider) {
		cp := &config.Provider{Name: "nearcloud", BaseURL: "https://cloud-api.near.ai", NearV4Models: []string{"m"}, E2EE: e2eeOn}
		opts := &Options{ProviderName: cp.Name, Provider: cp, Config: &config.Config{}}
		p, err := opts.newProvider()
		if err != nil {
			t.Fatal(err)
		}
		return p, cp
	}
	v3Provider := func() (*provpkg.Provider, *config.Provider) {
		cp := &config.Provider{Name: "nearcloud", BaseURL: "https://cloud-api.near.ai", E2EE: true}
		opts := &Options{ProviderName: cp.Name, Provider: cp, Config: &config.Config{}}
		p, err := opts.newProvider()
		if err != nil {
			t.Fatal(err)
		}
		return p, cp
	}

	pV4, cpV4 := v4Provider(true)
	pV3, cpV3 := v3Provider()

	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true, E2EE: &capture.E2EEOutcome{Attempted: true, KeyType: "ed25519"}}, pV4, cpV4); err != nil {
		t.Fatalf("valid near-v4 replay rejected: %v", err)
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: false}, pV4, cpV4); err == nil || !strings.Contains(err.Error(), "protocol mismatch") {
		t.Fatalf("unversioned capture under v4 config = %v, want protocol mismatch", err)
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true}, pV3, cpV3); err == nil || !strings.Contains(err.Error(), "protocol mismatch") {
		t.Fatalf("v4 capture under v3 config = %v, want protocol mismatch", err)
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true, TLSInference: &capture.TLSInferenceOutcome{Attempted: true}}, pV4, cpV4); err == nil {
		t.Fatal("v4 capture with TLSInference accepted")
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true, E2EE: &capture.E2EEOutcome{Attempted: true, KeyType: "ecdsa"}}, pV4, cpV4); err == nil {
		t.Fatal("v4 capture with ecdsa key_type accepted")
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true, E2EE: &capture.E2EEOutcome{Attempted: true, KeyType: ""}}, pV4, cpV4); err == nil {
		t.Fatal("v4 capture with attempted E2EE and empty key_type accepted")
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true, E2EE: &capture.E2EEOutcome{Attempted: false, KeyType: "ecdsa"}}, pV4, cpV4); err == nil {
		t.Fatal("v4 capture with unattempted ecdsa key_type accepted")
	}
	if err := validateNearV4Replay(&capture.Manifest{Provider: "nearcloud", Model: "m", NearV4: true}, pV4, &config.Provider{Name: "nearcloud", E2EE: false}); err == nil {
		t.Fatal("v4 capture with e2ee=false accepted in validateNearV4Replay")
	}

	// Direct verify.Run with incompatible CapturedE2EE, CapturedTLSInference, or disabled E2EE fails closed.
	for _, tc := range []struct {
		name string
		e2ee *attestation.E2EETestResult
		tls  *attestation.TLSInferenceResult
	}{
		{"ecdsa_attempted", &attestation.E2EETestResult{Attempted: true, KeyType: "ecdsa"}, nil},
		{"empty_attempted", &attestation.E2EETestResult{Attempted: true, KeyType: ""}, nil},
		{"ecdsa_unattempted", &attestation.E2EETestResult{Attempted: false, KeyType: "ecdsa"}, nil},
		{"tls_inference", nil, &attestation.TLSInferenceResult{Attempted: true}},
	} {
		if _, err := Run(t.Context(), &Options{
			Provider:             cpV4,
			ProviderName:         cpV4.Name,
			ModelName:            "m",
			Config:               &config.Config{},
			CapturedE2EE:         tc.e2ee,
			CapturedTLSInference: tc.tls,
		}); err == nil {
			t.Fatalf("Run(%s) accepted invalid near-v4 replay outcome", tc.name)
		}
	}
	cpNoE2EE := &config.Provider{Name: "nearcloud", BaseURL: "https://cloud-api.near.ai", NearV4Models: []string{"m"}, E2EE: false}
	if _, err := Run(t.Context(), &Options{
		Provider:     cpNoE2EE,
		ProviderName: cpNoE2EE.Name,
		ModelName:    "m",
		Config:       &config.Config{},
	}); err == nil {
		t.Fatal("Run with near-v4 and e2ee=false accepted")
	}

	// Capture + Replay round-trip records near_v4: true in manifest.json and
	// refuses replay if re-verified under a non-v4 route config.
	veniceV4CP := &config.Provider{
		Name:    "venice",
		BaseURL: "https://api.venice.ai",
		E2EE:    true,
		Routes:  []config.VeniceRoute{{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "near-v4", Format: attestation.FormatNear}},
	}
	f, err := os.Open("../provider/venice/testdata/near-v4.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(gz)
	gz.Close()
	if err != nil {
		t.Fatal(err)
	}
	var env struct {
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(env.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	replayTime := time.Date(2026, 12, 25, 22, 0, 0, 0, time.UTC)
	entry := capture.RecordedEntry{
		Method: http.MethodGet,
		URL:    "https://api.venice.ai/api/v1/tee/attestation/near/4?model=e2ee-qwen3-8-27b&nonce=" + nonce.Hex() + "&signing_algo=ed25519",
		Status: http.StatusOK,
		Headers: http.Header{
			"Content-Type": []string{"application/json"},
		},
		Body: body,
	}
	captureRoot := t.TempDir()
	baseClient := &http.Client{Transport: capture.NewReplayTransport([]capture.RecordedEntry{entry})}
	_, err = Run(t.Context(), &Options{
		Config:           &config.Config{},
		Provider:         veniceV4CP,
		ProviderName:     "venice",
		ModelName:        "e2ee-qwen3-8-27b",
		Offline:          false,
		Client:           baseClient,
		MetadataClient:   baseClient,
		Nonce:            nonce,
		CapturedE2EE:     &attestation.E2EETestResult{Attempted: true, KeyType: "ed25519", Detail: "NEAR v4 synthetic"},
		CaptureDir:       captureRoot,
		VerificationTime: replayTime,
	})
	if err != nil {
		t.Fatalf("near-v4 capture Run: %v", err)
	}
	dirs, err := os.ReadDir(captureRoot)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("capture dirs = %v, %v", dirs, err)
	}
	savedDir := filepath.Join(captureRoot, dirs[0].Name())
	manifest, _, err := capture.Load(savedDir)
	if err != nil {
		t.Fatalf("capture.Load: %v", err)
	}
	if !manifest.NearV4 {
		t.Fatal("saved near-v4 manifest missing near_v4=true")
	}
	if _, err := Replay(t.Context(), savedDir, func(string) (*config.Config, *config.Provider, error) {
		return &config.Config{}, veniceV4CP, nil
	}); err != nil {
		t.Fatalf("near-v4 Replay failed: %v", err)
	}
	veniceV1CP := &config.Provider{
		Name:    "venice",
		BaseURL: "https://api.venice.ai",
		E2EE:    true,
		Routes:  []config.VeniceRoute{{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "v1", Format: attestation.FormatDstack}},
	}
	if _, err := Replay(t.Context(), savedDir, func(string) (*config.Config, *config.Provider, error) {
		return &config.Config{}, veniceV1CP, nil
	}); err == nil || !strings.Contains(err.Error(), "protocol mismatch") {
		t.Fatalf("v4 capture replayed with v1 route = %v, want protocol mismatch", err)
	}
}
