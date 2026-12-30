package verify

import (
	"bytes"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/attestpipeline"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/tlsct/testtls"
)

func admissionRoutes() []config.VeniceRoute {
	return []config.VeniceRoute{
		{Model: "e2ee-qwen3-8-27b", Upstream: "Qwen/Qwen3.8-27B", Protocol: "v1", Format: attestation.FormatDstack},
		{Model: "e2ee-glm-5-3-p", Upstream: "z-ai/glm-5.3", Protocol: "v1", Format: attestation.FormatACI1},
	}
}

func TestVeniceStandaloneAdmission(t *testing.T) {
	testtls.RunWithFallbackRoot(t, func(t *testing.T, a *testtls.Authority) {
		t.Helper()
		for _, format := range []string{"venice_dstack", "venice_aci"} {
			modes := []string{"default", "disabled", "enforced", "blocked", "replay", "offline", "mismatch", "error", "enforced-error", "binding"}
			if format == "venice_aci" {
				modes = append(modes, "custody", "unknown-root", "allowed-root", "bad-digest", "expired", attestation.FactorACIKeysetBinding, attestation.FactorACISessionVerified, attestation.FactorACISessionHost, attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified)
			} else {
				modes = append(modes, "missing-key", "missing-manager")
			}
			for _, mode := range modes {
				t.Run(format+"/"+mode, func(t *testing.T) { testVeniceAdmission(t, a, format, mode) })
			}
		}
	})
}

func testVeniceAdmission(t *testing.T, a *testtls.Authority, format, mode string) {
	t.Helper()
	m, entries, err := capture.Load("../integration/testdata/current/" + format)
	if err != nil {
		t.Fatal(err)
	}
	if format == "venice_dstack" {
		_, lookup, loadErr := capture.Load("../integration/testdata/launcher_index")
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		entries = append(entries, lookup[1:]...)
	}
	nonce, err := attestation.ParseNonce(m.NonceHex)
	if err != nil {
		t.Fatal(err)
	}
	var posts atomic.Int32
	server := a.NewTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/chat/completions" {
			t.Error("unexpected request")
		}
		if mode == "error" || mode == "enforced-error" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		writeVeniceResponse(t, w, r)
	}))
	defer server.Close()
	rewriteProbeEntries(t, entries, server.URL, m.Model, mode)
	cp := &config.Provider{Name: "venice", Routes: admissionRoutes(), BaseURL: server.URL, APIKey: "test", E2EE: mode != "disabled"}
	var dir string
	if mode == "missing-key" {
		cp.APIKey = ""
		dir = t.TempDir()
	}
	cfg := probePolicy(cp, mode, format)
	now := m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)
	if mode == "expired" {
		// The ACI fixture expires at this exact second.
		now = time.Unix(1800750057, 0)
	}
	client := &http.Client{Transport: capture.NewReplayTransport(entries)}
	report, err := Run(t.Context(), &Options{
		Config: cfg, Provider: cp, ProviderName: cp.Name, ModelName: m.Model,
		Nonce: nonce, Client: client, MetadataClient: client, VerificationTime: now, CaptureDir: dir,
		replay: mode == "replay", Offline: mode == "offline",
	})
	if mode == "mismatch" || mode == "missing-key" || (format == "venice_dstack" && mode == "binding") {
		if err == nil || report != nil || posts.Load() != 0 {
			t.Fatal("invalid route reached probe or report")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if format == "venice_dstack" {
		if mode == "missing-manager" {
			assertMissingManager(t, report.BlockedFactors())
		}
		if posts.Load() != 0 || (mode != "offline" && !report.Blocked()) {
			t.Fatal("missing source exchanges must prevent the probe")
		}
		return
	}
	checkACIAdmission(t, report, mode, posts.Load(), now)
	if mode == "default" {
		checkLaterAdmission(t, report, entries, server.URL, nonce, now)
	}
}

func checkACIAdmission(t *testing.T, report *attestation.VerificationReport, mode string, posts int32, now time.Time) {
	t.Helper()
	want := int32(0)
	switch mode {
	case "default", "disabled", "enforced", "error", "enforced-error":
		want = 1
	case "custody", "unknown-root", "allowed-root", "bad-digest":
		if mode == "allowed-root" {
			want = 1
		}
		enforced := mode == "unknown-root"
		if report.Blocked() != enforced || !slices.ContainsFunc(report.Factors, func(f attestation.FactorResult) bool {
			return f.Name == attestation.FactorACIKeyCustody && f.Status == attestation.Fail && f.Enforced == enforced
		}) {
			t.Error("expected visible custody failure under selected policy")
		}
	case attestation.FactorACIKeysetBinding, attestation.FactorACISessionVerified, attestation.FactorACISessionHost, attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified:
		blocked := report.BlockedFactors()
		if len(blocked) != 1 || blocked[0].Name != mode {
			t.Fatal("expected only the selected factor to block the probe")
		}
	case "expired":
		if !report.ACIKeysetExpired(now) {
			t.Error("expected expired keyset")
		}
	}
	if posts != want {
		t.Errorf("posts=%d want %d", posts, want)
	}
	checkProbeResult(t, report, mode, want)
	for _, name := range []string{attestation.FactorACIReceiptVerified, attestation.FactorACIRequestTransformationVerified} {
		status := attestation.Skip
		if mode == name || mode == "allowed-root" || mode == "default" || mode == "disabled" || mode == "enforced" {
			status = attestation.Fail
		}
		if !slices.ContainsFunc(report.Factors, func(f attestation.FactorResult) bool {
			return f.Name == name && f.Status == status && f.Enforced == (mode == name)
		}) {
			t.Errorf("expected %s %v", name, status)
		}
	}
}

func checkProbeResult(t *testing.T, report *attestation.VerificationReport, mode string, want int32) {
	t.Helper()
	for _, f := range report.Factors {
		if f.Name != attestation.FactorE2EEUsable {
			continue
		}
		if f.Deferred || (f.Status == attestation.Pass) != (want == 1 && mode != "error" && mode != "enforced-error") ||
			(mode == "blocked" && (!report.Blocked() || f.Status != attestation.Fail)) ||
			(mode == "enforced" && (!f.Enforced || report.Blocked())) ||
			((mode == "error" || mode == "custody" || mode == "bad-digest") && f.Status != attestation.Fail) ||
			(mode == "enforced-error" && (!report.Blocked() || f.Status != attestation.Fail)) {
			t.Errorf("probe status=%v deferred=%v blocked=%v", f.Status, f.Deferred, report.Blocked())
		}
		return
	}
	t.Fatal("missing probe factor")
}

// Recheck evidence that passed before the clock advanced. An initially
// invalid keyset would fail custody and hide a missing lifetime check.
func checkLaterAdmission(t *testing.T, report *attestation.VerificationReport, entries []capture.RecordedEntry, origin string, nonce attestation.Nonce, now time.Time) {
	t.Helper()
	client := &http.Client{Transport: capture.NewReplayTransport(entries)}
	a, err := venice.NewAttester(origin, "test", admissionRoutes(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.SetClient(client)
	raw, err := a.FetchAttestation(t.Context(), report.Model, nonce)
	if err != nil {
		t.Fatal(err)
	}
	_, nras := attestpipeline.VerifyNVIDIA(t.Context(), raw, nonce, client, false, attestation.DefaultNVIDIAVerifier(), attestpipeline.NRASJWTParserOptions(now)...)
	admission := attestation.NVIDIAAdmission(nras)
	if err := checkKeyOnlyAdmission(report.Model, raw, report, admission, now); err != nil {
		t.Fatal(err)
	}
	later := now.Add(24 * time.Hour)
	if report.BackendFormat == attestation.FormatACI1 {
		later = time.Unix(report.ACI.KeysetNotAfter, 0)
	} else if admission.Check(later) == nil {
		t.Fatal("fixture must have expired NRAS claims")
	}
	if checkKeyOnlyAdmission(report.Model, raw, report, admission, later) == nil {
		t.Error("expired evidence admitted")
	}
	for i, f := range report.Factors {
		if f.Name == report.E2EEBindingFactor {
			report.Factors[i].Status = attestation.Fail
			report.Factors[i].Enforced = false
		}
	}
	if report.Blocked() || checkKeyOnlyAdmission(report.Model, raw, report, attestation.AdmissionTime{}, now) == nil {
		t.Error("allowed binding failure did not prevent probe")
	}
}

func rewriteProbeEntries(t *testing.T, entries []capture.RecordedEntry, origin, model, mode string) {
	t.Helper()
	for i := range entries {
		e := &entries[i]
		if strings.HasPrefix(e.URL, "https://api.venice.ai/") {
			e.URL = origin + strings.TrimPrefix(e.URL, "https://api.venice.ai")
			switch mode {
			case "missing-manager":
				e.Body = bytes.ReplaceAll(e.Body, []byte(`"compose_manager_attestation"`), []byte(`"removed_manager"`))
				e.Body = bytes.ReplaceAll(e.Body, []byte("nearaidev/compose-manager-launcher"), []byte("removed/launcher"))
			case "missing-key":
				pattern := regexp.MustCompile(`("signing_public_key"\s*:\s*")[a-fA-F0-9]+`)
				e.Body = pattern.ReplaceAll(e.Body, []byte("${1}"))
			case "binding":
				replacement, err := e2ee.NewVeniceSession()
				if err != nil {
					t.Fatal(err)
				}
				public := replacement.ClientPubKeyHex()
				replacement.Zero()
				pattern := regexp.MustCompile(`("signing_public_key"\s*:\s*")[a-fA-F0-9]+`)
				e.Body = pattern.ReplaceAll(e.Body, []byte("${1}"+public))
			case "unknown-root", "allowed-root":
				// Reordering two recoverable signatures yields a different root
				// without changing the quote, keyset or client nonce.
				pattern := regexp.MustCompile(`("signature_chain"\s*:\s*\[\s*)"([a-fA-F0-9]+)"(\s*,\s*)"([a-fA-F0-9]+)"`)
				e.Body = pattern.ReplaceAll(e.Body, []byte(`${1}"${4}"${3}"${2}"`))
			case "bad-digest":
				pattern := regexp.MustCompile(`("workload_keyset_digest"\s*:\s*"sha256:)[a-fA-F0-9]+`)
				e.Body = pattern.ReplaceAll(e.Body, []byte("${1}"+strings.Repeat("0", 64)))
			case "custody":
				e.Body = bytes.ReplaceAll(e.Body, []byte("aci.e2ee.v1"), []byte("wrong-purpose"))
			case "mismatch":
				e.Body = bytes.ReplaceAll(e.Body, []byte(model), []byte("different-model"))
			}
		}
	}
}

func probePolicy(cp *config.Provider, mode, format string) *config.Config {
	cfg := &config.Config{Providers: map[string]*config.Provider{"venice": cp}}
	if mode == "enforced" || mode == "enforced-error" || mode == "blocked" {
		f := attestation.FormatDstack
		if format == "venice_aci" {
			f = attestation.FormatACI1
		}
		cfg.AllowFail = slices.DeleteFunc(config.MergedAllowFail("venice", f, cfg, false), func(name string) bool {
			return name == attestation.FactorE2EEUsable || mode == "blocked" && name == attestation.FactorCPUGPUChain
		})
	}
	if mode == "missing-manager" {
		cfg.AllowFail = attestation.WithAllowFail(config.MergedAllowFail("venice", attestation.FormatDstack, cfg, false), attestation.FactorComposeBinding)
	}
	if strings.HasPrefix(mode, "aci_") {
		cfg.AllowFail = slices.DeleteFunc(config.MergedAllowFail("venice", attestation.FormatACI1, cfg, false), func(name string) bool { return name == mode })
	}
	if mode == "custody" || mode == "allowed-root" || mode == "bad-digest" {
		cfg.AllowFail = attestation.WithAllowFail(config.MergedAllowFail("venice", attestation.FormatACI1, cfg, false), attestation.FactorACIKeyCustody)
	}
	return cfg
}

func assertMissingManager(t *testing.T, blocked []attestation.FactorResult) {
	t.Helper()
	for _, name := range []string{attestation.FactorCMQuote, attestation.FactorCMTCB, attestation.FactorCMActions} {
		if !slices.ContainsFunc(blocked, func(f attestation.FactorResult) bool { return f.Name == name && f.Status == attestation.Fail }) {
			t.Errorf("missing enforced %s failure", name)
		}
	}
}

func TestRunKeyProbeFailsClosedOnExpiredAdmission(t *testing.T) {
	m, entries, err := capture.Load("../integration/testdata/current/venice_dstack")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(m.NonceHex)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: capture.NewReplayTransport(entries)}
	a, err := venice.NewAttester("https://api.venice.ai", "test", admissionRoutes(), false)
	if err != nil {
		t.Fatal(err)
	}
	a.SetClient(client)
	raw, err := a.FetchAttestation(t.Context(), m.Model, nonce)
	if err != nil {
		t.Fatal(err)
	}
	now := m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)
	_, nras := attestpipeline.VerifyNVIDIA(t.Context(), raw, nonce, client, false, attestation.DefaultNVIDIAVerifier(), attestpipeline.NRASJWTParserOptions(now)...)
	admission := attestation.NVIDIAAdmission(nras)
	later := now.Add(24 * time.Hour)
	if admission.Check(later) == nil {
		t.Fatal("fixture must have expired NRAS claims")
	}
	opts := withProvider(t, &Options{
		ProviderName:     "venice",
		Provider:         &config.Provider{Name: "venice", BaseURL: "https://api.venice.ai", APIKey: "test", E2EE: true},
		ModelName:        m.Model,
		VerificationTime: later,
	})
	report := &attestation.VerificationReport{
		Model:             m.Model,
		BackendFormat:     attestation.FormatDstack,
		E2EEBindingFactor: attestation.FactorTEEReportData,
		Factors: []attestation.FactorResult{
			{Name: attestation.FactorTEEReportData, Status: attestation.Pass, Enforced: true},
		},
	}
	route := opts.prov.StaticRoute
	initial := verificationOutcome{
		raw:       raw,
		report:    report,
		admission: &admission,
	}
	got, err := runProbeAttempts(t.Context(), opts, &route, initial, opts.probeNow, nil)
	if err != nil {
		t.Fatalf("unexpected hard error: %v", err)
	}
	if got.e2ee == nil || got.e2ee.Err == nil || !strings.Contains(got.e2ee.Err.Error(), "NRAS JWT expired") {
		t.Fatalf("expired NRAS admission got %+v, want NRAS expiry error", got.e2ee)
	}
}

func TestRunKeyProbeMarksFailOnExpiredACIKeyset(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	opts := withProvider(t, &Options{
		ProviderName:     "venice",
		Provider:         &config.Provider{Name: "venice", BaseURL: "https://api.venice.ai", APIKey: "test", E2EE: true},
		ModelName:        "e2ee-gpt-oss-120b-p",
		VerificationTime: now,
	})
	raw := &attestation.RawAttestation{
		BackendFormat:     attestation.FormatACI1,
		Model:             "e2ee-gpt-oss-120b-p",
		SigningKey:        "04" + strings.Repeat("aa", 64),
		ACIKeysetNotAfter: now.Unix(),
	}
	report := &attestation.VerificationReport{
		Model:             "e2ee-gpt-oss-120b-p",
		BackendFormat:     attestation.FormatACI1,
		E2EEBindingFactor: attestation.FactorGWReportData,
		ACI:               &attestation.ACIReportState{KeysetNotAfter: now.Unix()},
		Factors: []attestation.FactorResult{
			{Name: attestation.FactorGWReportData, Status: attestation.Pass, Enforced: true},
			{Name: attestation.FactorE2EEUsable, Status: attestation.Skip, Deferred: true},
		},
	}
	route, err := provider.NewResolvedRoute("https://api.venice.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	isFailure, err := opts.checkKeyProbe(&route, raw, report, now)
	if err == nil || !isFailure {
		t.Fatalf("checkKeyProbe expired ACI keyset = (isFailure=%v, err=%v), want (true, non-nil)", isFailure, err)
	}
	report.FinalizeE2EEProbe(&attestation.E2EETestResult{Err: err, KeyType: raw.E2EEKeyType()})
	if !slices.ContainsFunc(report.Factors, func(f attestation.FactorResult) bool {
		return f.Name == attestation.FactorE2EEUsable && f.Status == attestation.Fail
	}) {
		t.Fatalf("expected e2ee_usable Fail after expired ACI keyset, got %+v", report.Factors)
	}
}

func TestUnpinnedCapturedE2EEDemotedOnRejectedKey(t *testing.T) {
	m, entries, err := capture.Load("../integration/testdata/current/venice_aci")
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(m.NonceHex)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		mode   string
		replay bool
		atTime time.Time
	}{
		{"run expired keyset", "expired", false, time.Unix(1800750057, 0)},
		{"replay expired keyset", "expired", true, time.Unix(1800750057, 0)},
		{"run custody failure", "custody", false, m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)},
		{"replay custody failure", "custody", true, m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)},
		{"replay reportdata binding failure", "binding", true, m.CapturedAt.Add(time.Duration(m.DurationMS) * time.Millisecond)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copied := make([]capture.RecordedEntry, len(entries))
			copy(copied, entries)
			rewriteProbeEntries(t, copied, "https://api.venice.ai", m.Model, tc.mode)
			cp := &config.Provider{Name: "venice", Routes: admissionRoutes(), BaseURL: "https://api.venice.ai", APIKey: "test", E2EE: true}
			cfg := probePolicy(cp, tc.mode, "venice_aci")
			client := &http.Client{Transport: capture.NewReplayTransport(copied)}
			report, err := Run(t.Context(), &Options{
				Config:           cfg,
				Provider:         cp,
				ProviderName:     cp.Name,
				ModelName:        m.Model,
				Nonce:            nonce,
				Client:           client,
				MetadataClient:   client,
				VerificationTime: tc.atTime,
				replay:           tc.replay,
				CapturedE2EE:     &attestation.E2EETestResult{Attempted: true, Detail: "captured pass", KeyType: "secp256k1"},
			})
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			var found bool
			for _, f := range report.Factors {
				if f.Name == attestation.FactorE2EEUsable {
					found = true
					if f.Status != attestation.Fail {
						t.Fatalf("e2ee_usable = (%v, detail=%q), want Fail when current verification rejects key", f.Status, f.Detail)
					}
				}
			}
			if !found {
				t.Fatal("missing e2ee_usable factor")
			}
		})
	}
}
