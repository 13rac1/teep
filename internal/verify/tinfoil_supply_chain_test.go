package verify

import (
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/provider/tinfoil"
)

// tinfoilReplayClient answers from the recorded Tinfoil capture only, so
// the Sigstore bundle of the capture is verified without a network request.
func tinfoilReplayClient(t *testing.T) *http.Client {
	t.Helper()
	_, entries, err := capture.Load(tinfoilFixture)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Transport: capture.NewReplayTransport(entries)}
}

// recordedCodeMeasurements returns the measurements of the verified predicate
// in the Tinfoil capture.
func recordedCodeMeasurements(t *testing.T) *tinfoil.CodeMeasurements {
	t.Helper()
	sv := tinfoil.NewReplaySigstoreVerifier(tinfoilReplayClient(t))
	predicate, _, _, err := sv.FetchAndVerify(t.Context(), tinfoil.RouterRepo)
	if err != nil {
		t.Fatal(err)
	}
	code, err := tinfoil.ParseMultiPlatformPredicate(predicate)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func replayTinfoilSupplyChain(t *testing.T, client *http.Client, tdx *attestation.TDXVerifyResult, sev *attestation.SEVVerifyResult) *attestation.TinfoilSupplyChainResult {
	t.Helper()
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil, TinfoilRepo: tinfoil.RouterRepo}
	result := verifyTinfoilSupplyChain(t.Context(), raw, tdx, sev, true, "model",
		attestation.MeasurementPolicy{}, false, client, tinfoil.NewReplaySigstoreVerifier)
	if result == nil {
		t.Fatal("no supply chain result")
	}
	return result
}

func TestVerifyTinfoilSupplyChainSEVMeasurement(t *testing.T) {
	code := recordedCodeMeasurements(t)
	measurement, err := hex.DecodeString(code.SNPMeasurement)
	if err != nil {
		t.Fatal(err)
	}

	result := replayTinfoilSupplyChain(t, tinfoilReplayClient(t), nil, &attestation.SEVVerifyResult{Measurement: measurement})
	if !result.SigstoreVerified || result.SigstoreErr != nil || !strings.Contains(result.SigstoreDetail, tinfoil.RouterRepo) {
		t.Fatalf("sigstore not verified: %+v", result)
	}
	if len(result.Components) != 1 || result.Components[0].Repo != tinfoil.RouterRepo || !result.Components[0].SigstoreVerified {
		t.Fatalf("components = %+v, want the verified router repo", result.Components)
	}
	if !result.CodeMatch || result.CodeMatchErr != nil || !strings.Contains(result.CodeMatchDetail, "SEV-SNP code measurement matches") {
		t.Fatalf("matching measurement not accepted: match=%v err=%v detail=%q", result.CodeMatch, result.CodeMatchErr, result.CodeMatchDetail)
	}

	wrong := append([]byte(nil), measurement...)
	wrong[0] ^= 0xff
	result = replayTinfoilSupplyChain(t, tinfoilReplayClient(t), nil, &attestation.SEVVerifyResult{Measurement: wrong})
	if result.CodeMatch || result.CodeMatchErr == nil || !strings.Contains(result.CodeMatchErr.Error(), "SEV-SNP measurement mismatch") {
		t.Fatalf("changed measurement accepted: match=%v err=%v", result.CodeMatch, result.CodeMatchErr)
	}
}

func TestVerifyTinfoilSupplyChainWithoutParsedEvidence(t *testing.T) {
	for name, tc := range map[string]struct {
		tdx *attestation.TDXVerifyResult
		sev *attestation.SEVVerifyResult
	}{
		"no evidence":      {},
		"TDX parse failed": {tdx: &attestation.TDXVerifyResult{ParseErr: errors.New("bad quote")}},
		"SEV parse failed": {sev: &attestation.SEVVerifyResult{ParseErr: errors.New("bad report")}},
	} {
		t.Run(name, func(t *testing.T) {
			result := replayTinfoilSupplyChain(t, tinfoilReplayClient(t), tc.tdx, tc.sev)
			if result.CodeMatch || result.CodeMatchErr == nil || !strings.Contains(result.CodeMatchErr.Error(), "no parseable TDX or SEV-SNP result") {
				t.Fatalf("code match without evidence: match=%v err=%v", result.CodeMatch, result.CodeMatchErr)
			}
			if result.TDXPolicyErr != nil || result.TDXPolicyDetail != "" {
				t.Fatalf("TDX policy ran on unparsed evidence: %v %q", result.TDXPolicyErr, result.TDXPolicyDetail)
			}
		})
	}
}

func TestVerifyTinfoilSupplyChainTDX(t *testing.T) {
	code := recordedCodeMeasurements(t)
	rtmr := func(value string) (out [48]byte) {
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != len(out) {
			t.Fatalf("recorded RTMR %q is not 48 bytes: %v", value, err)
		}
		copy(out[:], decoded)
		return out
	}
	matching := func() *attestation.TDXVerifyResult {
		tdx := &attestation.TDXVerifyResult{}
		tdx.RTMRs[1] = rtmr(code.RTMR1)
		tdx.RTMRs[2] = rtmr(code.RTMR2)
		return tdx
	}

	t.Run("matching RTMRs", func(t *testing.T) {
		result := replayTinfoilSupplyChain(t, tinfoilReplayClient(t), matching(), nil)
		if !result.CodeMatch || result.CodeMatchErr != nil || !strings.Contains(result.CodeMatchDetail, "TDX code measurements match") {
			t.Fatalf("matching RTMRs not accepted: match=%v err=%v detail=%q", result.CodeMatch, result.CodeMatchErr, result.CodeMatchDetail)
		}
		// The capture holds no hardware measurements, so that fetch fails and the
		// failure is reported with the component that was not verified.
		if result.HWMatch != "" || result.HWMatchErr == nil || !strings.Contains(result.HWMatchErr.Error(), "fetch hardware measurements") {
			t.Fatalf("hardware match = %q, %v; want the fetch failure", result.HWMatch, result.HWMatchErr)
		}
		last := result.Components[len(result.Components)-1]
		if last.Repo != tinfoil.HardwareMeasurementsRepo || last.SigstoreErr == nil || last.SigstoreVerified {
			t.Fatalf("hardware component = %+v, want a Sigstore failure", last)
		}
	})
	t.Run("changed RTMR1", func(t *testing.T) {
		tdx := matching()
		tdx.RTMRs[1][0] ^= 0xff
		result := replayTinfoilSupplyChain(t, tinfoilReplayClient(t), tdx, nil)
		if result.CodeMatch || result.CodeMatchErr == nil || !strings.Contains(result.CodeMatchErr.Error(), "RTMR1 mismatch") {
			t.Fatalf("changed RTMR1 accepted: match=%v err=%v", result.CodeMatch, result.CodeMatchErr)
		}
	})
	t.Run("policy failure is reported", func(t *testing.T) {
		// An empty quote body has no TD_ATTRIBUTES, so the policy fails.
		result := replayTinfoilSupplyChain(t, tinfoilReplayClient(t), matching(), nil)
		if result.TDXPolicyErr == nil || !strings.Contains(result.TDXPolicyDetail, "Tinfoil TDX policy checks failed") {
			t.Fatalf("policy = %v %q, want a failure", result.TDXPolicyErr, result.TDXPolicyDetail)
		}
	})
}

func TestVerifyTinfoilSupplyChainSigstoreFailure(t *testing.T) {
	// A client without recorded answers cannot fetch the release.
	empty := &http.Client{Transport: capture.NewReplayTransport(nil)}
	result := replayTinfoilSupplyChain(t, empty, nil, &attestation.SEVVerifyResult{})
	if result.SigstoreVerified || result.SigstoreErr == nil || !strings.Contains(result.SigstoreErr.Error(), "fetch latest release tag") {
		t.Fatalf("sigstore = %v, %v; want the fetch failure", result.SigstoreVerified, result.SigstoreErr)
	}
	if len(result.Components) != 1 || result.Components[0].SigstoreErr == nil || result.Components[0].SigstoreVerified {
		t.Fatalf("components = %+v, want one failed component", result.Components)
	}
	if result.CodeMatch || result.CodeMatchErr != nil {
		t.Fatalf("code measurements compared after a Sigstore failure: %v %v", result.CodeMatch, result.CodeMatchErr)
	}

	// A bundle whose transparency log signature (the first "sig" member)
	// is changed fails the log inclusion check.
	dir := copyTinfoilCapture(t, func(b []byte) []byte { return changeBundleValue(t, b, `"sig":`) })
	_, entries, err := capture.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	tampered := &http.Client{Transport: capture.NewReplayTransport(entries)}
	result = replayTinfoilSupplyChain(t, tampered, nil, &attestation.SEVVerifyResult{})
	if result.SigstoreVerified || result.SigstoreErr == nil || result.CodeMatch ||
		!strings.Contains(result.SigstoreErr.Error(), "transparency log signature does not match") {
		t.Fatalf("changed bundle: verified=%v err=%v match=%v; want the transparency log signature error", result.SigstoreVerified, result.SigstoreErr, result.CodeMatch)
	}
}

func TestVerifyTinfoilSupplyChainOfflineRunsTDXPolicyOnly(t *testing.T) {
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil, TinfoilRepo: tinfoil.RouterRepo}
	result := verifyTinfoilSupplyChain(t.Context(), raw, &attestation.TDXVerifyResult{}, nil, true, "model",
		attestation.MeasurementPolicy{}, true, nil, func(*http.Client) *tinfoil.SigstoreVerifier {
			t.Fatal("offline verification created a Sigstore verifier")
			return nil
		})
	if result.TDXPolicyErr == nil || !strings.Contains(result.TDXPolicyDetail, "Tinfoil TDX policy checks failed") {
		t.Fatalf("policy = %v %q, want a failure", result.TDXPolicyErr, result.TDXPolicyDetail)
	}
	if result.SigstoreVerified || result.SigstoreErr != nil || len(result.Components) != 0 {
		t.Fatalf("offline verification used Sigstore: %+v", result)
	}
}
