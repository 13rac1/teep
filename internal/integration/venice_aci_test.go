package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/venice"
	"github.com/13rac1/teep/internal/verify"
)

// TestVerifyRun_VeniceACI_Fixture replays the current Venice ACI/1
// attestation through the full verify.Run production code path (GH #113),
// including in-test mutations for omitted and invalid GPU evidence.
// ACI/1 attests the private-ai-gateway CVM, not the machine serving
// inference, so the report puts the quote in the gateway tier: the gateway
// chain, the key custody factor, and the gateway compose binding are
// enforced and must pass; the core tee_* factors fail and are waived by
// VeniceACIDefaultAllowFail. The fixture is selected via the "venice_aci"
// prefix, which the bare "venice" (dstack) fixture lookup excludes — SEE:
// findFixtureDir.
func TestVerifyRun_VeniceACI_Fixture(t *testing.T) {
	for _, mode := range []string{"default", "no-gpu", "invalid-gpu"} {
		t.Run(mode, func(t *testing.T) { testVeniceACIFixture(t, mode) })
	}
}

func mutateVeniceACIGPU(t *testing.T, env *fixtureEnv, mode string) {
	t.Helper()
	if mode == "default" {
		return
	}
	env.entries = slices.DeleteFunc(env.entries, func(entry capture.RecordedEntry) bool {
		return strings.HasPrefix(entry.URL, "https://nras.attestation.nvidia.com/")
	})
	body := env.entries[0].Body
	switch mode {
	case "no-gpu":
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatalf("decode fixture body: %v", err)
		}
		if _, ok := fields["nvidia_payload"]; !ok {
			t.Fatal("fixture missing nvidia_payload")
		}
		delete(fields, "nvidia_payload")
		fields["gpu_evidence_omitted"] = json.RawMessage("true")
		mutated, err := json.Marshal(fields)
		if err != nil {
			t.Fatalf("encode mutated fixture body: %v", err)
		}
		env.entries[0].Body = mutated
	case "invalid-gpu":
		var payload struct {
			Value json.RawMessage `json:"nvidia_payload"`
		}
		if _, _, err := jsonstrict.Unmarshal(body, &payload); err != nil || len(payload.Value) == 0 {
			t.Fatal("fixture missing nvidia_payload")
		}
		env.entries[0].Body = bytes.Replace(body, payload.Value, []byte(`"AAAA"`), 1)
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	env.client = &http.Client{Transport: capture.NewReplayTransport(env.entries)}
}

func testVeniceACIFixture(t *testing.T, mode string) {
	t.Helper()
	env := loadFixture(t, "venice_aci")
	mutateVeniceACIGPU(t, &env, mode)
	baseURL := extractBaseURL(t, env.entries)
	t.Logf("base URL: %s", baseURL)

	cfg, cp := veniceReplayConfig(t, baseURL, false)
	opts := &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Offline:          false,
		Client:           env.client,
		Nonce:            env.nonce,
		VerificationTime: fixtureVerificationTime(&env),
	}
	if mode != "invalid-gpu" {
		opts.CapturedE2EE = fixtureE2EEResult(env.manifest.E2EE)
	}

	report, err := verify.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	logReportScore(t, report)
	assertNoEnforcedFailures(t, report)
	// The compatibility route binds the signing key, not the keyset digest:
	// the report carries no digest, so responses are not checked against one.
	if report.ACI != nil && report.ACI.KeysetDigest != "" {
		t.Errorf("compatibility-route report carries keyset digest %q", report.ACI.KeysetDigest)
	}

	assertMustPass(t, report, []string{
		"nonce_match",
		"signing_key_present",
		"aci_key_custody",
		"gateway_nonce_match",
		"gateway_tee_quote_present",
		"gateway_tee_tcb_current",
		"gateway_tee_tcb_not_revoked",
		"gateway_tee_quote_structure",
		"gateway_tee_cert_chain",
		"gateway_tee_quote_signature",
		"gateway_tee_debug_disabled",
		"gateway_tee_measurement",
		"gateway_tee_boot_config",
		"gateway_tee_reportdata_binding",
		"gateway_compose_binding",
		"gateway_event_log_integrity",
	})

	switch mode {
	case "default":
		assertMustPass(t, report, []string{
			"e2ee_usable",
			"nvidia_payload_present",
			"nvidia_signature",
			"nvidia_claims",
			"nvidia_nonce_client_bound",
			"nvidia_nras_verified",
		})
		if report.AllowedFailed != 21 {
			t.Errorf("ACI allowed failures = %d, want 21", report.AllowedFailed)
		}
	case "no-gpu":
		// When GPU evidence is omitted, the payload check fails and dependent checks skip.
		if f := findFactor(t, report, "nvidia_payload_present"); f.Status != attestation.Fail || f.Enforced {
			t.Error("missing allowed payload failure")
		}
		for _, name := range []string{"nvidia_signature", "nvidia_claims", "nvidia_nonce_client_bound", "nvidia_nras_verified"} {
			if f := findFactor(t, report, name); f.Status != attestation.Skip || f.Enforced {
				t.Errorf("%s: status=%s enforced=%v, want an allowed Skip without GPU evidence", name, f.Status, f.Enforced)
			}
		}
	case "invalid-gpu":
		assertMustPass(t, report, []string{"nvidia_payload_present"})
		for _, name := range []string{"nvidia_signature", "nvidia_claims", "nvidia_nonce_client_bound"} {
			if f := findFactor(t, report, name); f.Status != attestation.Fail || f.Enforced {
				t.Errorf("%s: status=%s enforced=%v, want an allowed Fail on invalid GPU evidence", name, f.Status, f.Enforced)
			}
		}
	}

	// E2EE authorization must read the gateway binding factor: the E2EE key
	// is the gateway's, and the core tee_reportdata_binding never passes.
	if report.E2EEBindingFactor != attestation.FactorGWReportData {
		t.Errorf("E2EEBindingFactor = %q, want %q", report.E2EEBindingFactor, attestation.FactorGWReportData)
	}

	// The core factors that describe the unattested inference host and
	// missing compatibility session/keyset bindings must fail visibly
	// (allowed, never hidden as NotApplicable or passing).
	for _, name := range []string{
		"aci_keyset_binding",
		"aci_session_verified",
		"aci_session_host_attested",
		"tee_quote_present",
		"tee_reportdata_binding",
		"compose_binding",
		"cpu_gpu_chain",
		"build_transparency_log",
	} {
		f := findFactor(t, report, name)
		if f.Status != attestation.Fail || f.Enforced {
			t.Errorf("%s: status=%s enforced=%v, want an allowed Fail", name, f.Status, f.Enforced)
		}
	}
	wantResponse := attestation.Fail
	if mode == "invalid-gpu" {
		wantResponse = attestation.Skip
	}
	for _, name := range []string{"aci_receipt_verified", "aci_request_transformation_verified"} {
		if f := findFactor(t, report, name); f.Enforced || f.Status != wantResponse {
			t.Errorf("%s = %v enforced %v, want %v allowed", name, f.Status, f.Enforced, wantResponse)
		}
	}

	// The report must not present the gateway's platform as the model
	// endpoint's.
	if hw, ok := report.Metadata["hardware"]; ok {
		t.Errorf("report claims Hardware %q for a gateway-only attestation", hw)
	}
	if _, ok := report.Metadata["gateway_downstream_tls"]; !ok {
		t.Error("gateway_downstream_tls metadata missing — the attested downstream pin must be reported")
	}
}

// loadACIRaw parses the attestation response body of the current
// Venice ACI/1 fixture.
func loadACIRaw(t *testing.T) *attestation.RawAttestation {
	t.Helper()
	dir := findFixtureDir(t, "venice_aci")
	body, err := os.ReadFile(filepath.Join(dir,
		"responses", "0001_api.venice.ai_api_v1_tee_attestation.body"))
	if err != nil {
		t.Fatalf("read fixture attestation body: %v", err)
	}
	var meta struct {
		Model    string `json:"model"`
		Upstream string `json:"upstream_model"`
		Nonce    string `json:"nonce"`
	}
	if _, _, err := jsonstrict.Unmarshal(body, &meta); err != nil {
		t.Fatalf("extract venice_aci metadata: %v", err)
	}
	nonce, err := attestation.ParseNonce(meta.Nonce)
	if err != nil {
		t.Fatalf("parse venice_aci nonce: %v", err)
	}
	route := config.VeniceRoute{Model: meta.Model, Upstream: meta.Upstream, Protocol: "v1", Format: attestation.FormatACI1}
	raw, err := venice.ParseAttestationResponse(context.Background(), body, route, nonce)
	if err != nil {
		t.Fatalf("parse venice_aci: %v", err)
	}
	if raw.BackendFormat != attestation.FormatACI1 {
		t.Fatalf("venice_aci parsed as %q, want aci/1", raw.BackendFormat)
	}
	return raw
}

// trustServerFailure fails every request to one Proof of Cloud trust server
// at transport level and sends all other requests to the fixture replay. The
// error text carries the current time, as a TLS certificate error does.
type trustServerFailure struct {
	host string
	next http.RoundTripper
}

func (f trustServerFailure) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host == f.host {
		return nil, errors.New("tls: failed to verify certificate: x509: certificate has expired or is not yet valid: current time " +
			time.Now().UTC().Format(time.RFC3339Nano) + " is after 2026-09-07T23:59:59Z")
	}
	return f.next.RoundTrip(req)
}

// A live transport error on an external check must replay as the same
// failure. One trust server fails during a captured Venice ACI/1
// verification; the capture self-check replays the saved capture and must
// produce the same report, so Run returns no error.
func TestVerifyRun_VeniceACI_CaptureRecordsTransportFailure(t *testing.T) {
	env := loadFixture(t, "venice_aci")
	baseURL := extractBaseURL(t, env.entries)
	cfg, cp := veniceReplayConfig(t, baseURL, false)
	const failingHost = "trust-server.scrtlabs.com"
	client := &http.Client{Transport: trustServerFailure{host: failingHost, next: env.client.Transport}}

	captureDir := t.TempDir()
	report, err := verify.Run(context.Background(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Client:           client,
		Nonce:            env.nonce,
		CaptureDir:       captureDir,
		CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
		VerificationTime: fixtureVerificationTime(&env),
	})
	if err != nil {
		t.Fatalf("verify.Run with capture: %v", err)
	}
	assertNoEnforcedFailures(t, report)
	f := findFactor(t, report, "gateway_cpu_id_registry")
	if !strings.Contains(f.Detail, failingHost) || !strings.Contains(f.Detail, "certificate has expired") {
		t.Fatalf("gateway_cpu_id_registry detail = %q, want the trust server transport failure", f.Detail)
	}

	dirs, err := os.ReadDir(captureDir)
	if err != nil || len(dirs) != 1 {
		t.Fatalf("capture dir entries = %v (err %v), want one capture", dirs, err)
	}
	_, entries, err := capture.Load(filepath.Join(captureDir, dirs[0].Name()))
	if err != nil {
		t.Fatalf("load capture: %v", err)
	}
	var failed int
	for i := range entries {
		if entries[i].Err != "" {
			failed++
		}
	}
	if failed == 0 {
		t.Error("capture holds no failed exchange; the trust server failure was not recorded")
	}
}
