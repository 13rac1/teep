package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/verify"
)

func TestVerifyReplay_VeniceNearV4_Current(t *testing.T) {
	fdir := findFixtureDir(t, "venice_near_v4")

	cfgLoader := func(string) (*config.Config, *config.Provider, error) {
		cfg, cp := loadVenicePolicy(t, "https://api.venice.ai", false, false)
		return cfg, cp, nil
	}

	result, err := verify.Replay(context.Background(), fdir, cfgLoader)
	if err != nil {
		t.Fatalf("verify.Replay(venice_near_v4): %v", err)
	}
	capturedReport, err := capture.LoadReport(fdir)
	if err != nil {
		t.Fatalf("capture.LoadReport(venice_near_v4): %v", err)
	}
	if err := verify.CompareReports(capturedReport, result.Text); err != nil {
		t.Fatalf("replayed report differs from captured report.txt: %v", err)
	}
	report := result.Report
	logReportScore(t, report)

	if report.Provider != "venice" || report.Model != "e2ee-deepseek-v4-1-flash-1017" {
		t.Fatalf("unexpected report identity: %s / %s", report.Provider, report.Model)
	}
	assertNoEnforcedFailures(t, report)
	assertMustPass(t, report, []string{
		"nonce_match",
		"tee_quote_present",
		"tee_cert_chain",
		"tee_quote_signature",
		"tee_debug_disabled",
		"tee_reportdata_binding",
		"nvidia_signature",
		"nvidia_nonce_client_bound",
		"nvidia_nras_verified",
		"e2ee_usable",
		"build_transparency_log",
		"component_recognition",
		"sigstore_verification",
		"compose_binding",
		"compose_manager_quote",
		"compose_manager_tcb",
		"gateway_nonce_match",
		"gateway_tee_quote_present",
		"gateway_tee_reportdata_binding",
		"gateway_compose_binding",
		"gateway_tee_tcb_current",
		"gateway_tee_tcb_not_revoked",
	})

	cmActions := findFactor(t, report, attestation.FactorCMActions)
	if cmActions.Status != attestation.Fail || cmActions.Enforced {
		t.Errorf("compose_manager_actions = status:%v enforced:%v, want allowed failure", cmActions.Status, cmActions.Enforced)
	}

	// Negative check: replaying a near-v4 capture against an explicit v1 route
	// must fail closed with a protocol mismatch error.
	v1Loader := func(string) (*config.Config, *config.Provider, error) {
		cfg, cp := loadVenicePolicy(t, "https://api.venice.ai", false, false)
		cp.Routes = []config.VeniceRoute{
			{Model: "e2ee-deepseek-v4-1-flash-1017", Upstream: "deepseek-ai/DeepSeek-V4.1-Flash-1017", Protocol: "v1", Format: attestation.FormatDstack},
		}
		return cfg, cp, nil
	}
	if _, err := verify.Replay(context.Background(), fdir, v1Loader); err == nil || !strings.Contains(err.Error(), "capture protocol mismatch") {
		t.Fatalf("verify.Replay with v1 route = %v, want capture protocol mismatch", err)
	}
}

func TestVerifyReplay_VeniceACI_Current(t *testing.T) {
	fdir := findFixtureDir(t, "venice_aci")

	cfgLoader := func(string) (*config.Config, *config.Provider, error) {
		cfg, cp := loadVenicePolicy(t, "https://api.venice.ai", false, false)
		return cfg, cp, nil
	}

	result, err := verify.Replay(context.Background(), fdir, cfgLoader)
	if err != nil {
		t.Fatalf("verify.Replay(venice_aci): %v", err)
	}
	capturedReport, err := capture.LoadReport(fdir)
	if err != nil {
		t.Fatalf("capture.LoadReport(venice_aci): %v", err)
	}
	if err := verify.CompareReports(capturedReport, result.Text); err != nil {
		t.Fatalf("replayed report differs from captured report.txt: %v", err)
	}
	report := result.Report
	logReportScore(t, report)

	if report.Provider != "venice" || report.Model != "e2ee-glm-5-3-p" {
		t.Fatalf("unexpected report identity: %s / %s", report.Provider, report.Model)
	}
	assertNoEnforcedFailures(t, report)
	assertMustPass(t, report, []string{
		"nonce_match",
		"signing_key_present",
		"e2ee_usable",
		"aci_key_custody",
		"nvidia_payload_present",
		"nvidia_nras_verified",
		"gateway_nonce_match",
		"gateway_tee_quote_present",
		"gateway_tee_reportdata_binding",
		"gateway_compose_binding",
		"gateway_tee_tcb_current",
		"gateway_tee_tcb_not_revoked",
	})

	compRec := findFactor(t, report, "component_recognition")
	if !strings.Contains(compRec.Detail, "7 gateway component(s) recognized") {
		t.Errorf("component_recognition detail = %q, want 7 gateway component(s) recognized", compRec.Detail)
	}

	for _, name := range []string{"aci_keyset_binding", "aci_session_verified", "aci_session_host_attested"} {
		f := findFactor(t, report, name)
		if f.Status != attestation.Fail || f.Enforced {
			t.Errorf("%s = status:%v enforced:%v, want allowed failure", name, f.Status, f.Enforced)
		}
	}
}
