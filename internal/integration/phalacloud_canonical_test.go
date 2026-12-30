package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/verify"
)

// TestVerifyRun_PhalaCloudCanonical_Fixture replays a live Phala Cloud
// capture of 2026-12-10 of the canonical ACI/1 report (/v1/aci/attestation),
// the attested sessions of the model, and the pinned E2EE test exchange
// through verify.Run with the production policy. The gateway evidence, the
// ACI/1 §3.2 statement binding of the client nonce, the key custody, the TLS
// key binding and the session audit pass and are enforced; the nonce
// factors (no echoed nonce) and the factors of the inference host (no quote
// or GPU evidence in the report) fail and are allowed.
func TestVerifyRun_PhalaCloudCanonical_Fixture(t *testing.T) {
	env := loadFixture(t, "phalacloud_aci")
	if !strings.HasPrefix(env.entries[0].URL, "https://tee.redpill.ai"+aci.CanonicalPath+"?nonce=") {
		t.Fatalf("first request %q is not the canonical report", env.entries[0].URL)
	}
	cfg, cp := buildVerifyRunConfig(env.manifest.Provider, "https://tee.redpill.ai")
	cp.E2EE = true
	report, err := verify.Run(context.Background(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Client:           env.client,
		Nonce:            env.nonce,
		CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
		VerificationTime: fixtureVerificationTime(&env),
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	logReportScore(t, report)
	assertPhalaSuiteSelection(t, report)
	assertGatewayComponents(t, report)
	assertMustPass(t, report, []string{
		"signing_key_present",
		"aci_key_custody",
		"aci_keyset_binding",
		"gateway_tee_quote_present",
		"gateway_tee_quote_structure",
		"gateway_tee_cert_chain",
		"gateway_tee_quote_signature",
		"gateway_tee_debug_disabled",
		"gateway_tee_measurement",
		"gateway_tee_boot_config",
		"gateway_tee_reportdata_binding",
		"gateway_compose_binding",
		"gateway_event_log_integrity",
		"tls_key_binding",
	})
	if f := findFactor(t, report, "tls_key_binding"); !f.Enforced {
		t.Error("tls_key_binding is not enforced")
	}
	// The fixture keyset lists this key for tee.redpill.ai, and the capture
	// recorded it as the peer key of the attestation connection.
	if report.TLSAuthority != "tee.redpill.ai" || report.TLSKeyFP != "dd7451eed78f36e8e230047e0e1e91955810f802fea052996fa83add370a00ce" {
		t.Errorf("transport identity %q %q, want the keyset TLS key of tee.redpill.ai", report.TLSAuthority, report.TLSKeyFP)
	}
	if f := findFactor(t, report, "gateway_tee_reportdata_binding"); !strings.Contains(f.Detail, "binds the keyset digest") || !f.Enforced {
		t.Errorf("gateway_tee_reportdata_binding = %q enforced=%v, want the §3.2 statement binding", f.Detail, f.Enforced)
	}
	// The session audit checks appear only in the detail of
	// aci_session_verified. The capture pins Chutes sessions too, so the
	// event-log replay and the compose binding of the Phala model CVM are
	// not listed. The factors of the inference host keep their own results.
	if f := findFactor(t, report, "aci_session_verified"); !strings.Contains(f.Detail, "The audit of each checked: channel binding of the session key; TDX quote structure") ||
		strings.Contains(f.Detail, "compose binding") {
		t.Errorf("aci_session_verified = %q, want the checks made for every pinned session", f.Detail)
	}
	for _, name := range []string{"nvidia_signature", "nvidia_nonce_client_bound", "tee_quote_present", "tee_cert_chain", "tee_measurement", "compose_binding", "aci_backend_named", "nonce_match", "gateway_nonce_match"} {
		if f := findFactor(t, report, name); f.Status == attestation.Pass || f.Enforced {
			t.Errorf("%s: status=%s enforced=%v, want an allowed failure", name, f.Status, f.Enforced)
		}
	}
	if report.ACI == nil || report.ACI.KeysetDigest == "" {
		t.Error("report carries no verified keyset digest")
	}
	// The pinned path admits an authorization only with a transport identity
	// and an E2EE key that a passed REPORTDATA binding authenticates.
	if _, err := report.TransportIdentity(); err != nil || !report.ReportDataBindingPassed() {
		t.Errorf("authorization material: identity err=%v, key bound=%v", err, report.ReportDataBindingPassed())
	}
	assertPinnedSessions(t, &env, report)
}

// The capture's pinned sessions: one Phala model CVM session and the Chutes
// sessions of the two Chutes bundles that the evidence limit allowed.
var fixtureSessionIDs = []string{
	"0c95acc681f05e81bbae70c7ba8665324fec983ca38135dbbcf26ee813f9a8a5",
	"0c9987d33a95d5c4d5787984518c65e20dcc48605417b6227cc5f48c35ac3ff6",
	"30d3c52a558407bbc59947ffbb2ac593b33c2e573681bdd792cb5a026c4952c1",
	"39fd14e84b7f9efd97a72c89e81fe767db9f3b413b9d70678dcdd8c1af392da2",
	"a8492604f9b72ece3803f9b933d7d891e48d193f6d804270fa9cc53df73016f7",
	"c6e5f4eb27848d5ce160bd8f953b5e3064f2910f5e6e5dc808d4b662b30628c1",
	"f057266cbee83f257e461f62228d3faf79374c537af947f02a5696de8b06b55c",
	"61898025cb724632c387e1d5bcef4ddfbabee0e86f4f51c208bef608837d8ac4",
	"a03c5ebf87c9ec30e9ec8532712076c901a57c7004694fc38645dcb1e7b4fbdf",
	"fb00dcda03a936e8a4e3150e606b629244b9e5108e72e9391e277f05bdfb5a1c",
}

// assertPinnedSessions requires the audit to pin exactly the sessions of the
// capture, and the captured E2EE test request to pin the same sessions. The
// gateway served that request through them (HTTP 200).
func assertPinnedSessions(t *testing.T, env *fixtureEnv, report *attestation.VerificationReport) {
	t.Helper()
	if f := findFactor(t, report, "aci_session_verified"); f.Status != attestation.Pass || !f.Enforced {
		t.Errorf("aci_session_verified: status %s, enforced %v; want an enforced pass", f.Status, f.Enforced)
	}
	if got, want := strings.Join(report.ACI.SessionIDs, ","), strings.Join(fixtureSessionIDs, ","); got != want {
		t.Errorf("pinned sessions %s, want %s", got, want)
	}
	var chat *capture.RecordedEntry
	for i := range env.entries {
		if strings.HasSuffix(env.entries[i].URL, "/v1/chat/completions") {
			chat = &env.entries[i]
		}
	}
	if chat == nil {
		t.Fatal("the capture has no E2EE test request")
	}
	if chat.Status != http.StatusOK {
		t.Errorf("E2EE test request status %d, want 200", chat.Status)
	}
	var body struct {
		Provider struct {
			ACISessionIDs []string `json:"aci_session_ids"`
		} `json:"provider"`
	}
	if err := json.Unmarshal(chat.ReqBody, &body); err != nil {
		t.Fatalf("E2EE test request body: %v", err)
	}
	if got, want := strings.Join(body.Provider.ACISessionIDs, ","), strings.Join(fixtureSessionIDs, ","); got != want {
		t.Errorf("request pinned %s, want %s", got, want)
	}
}

// A gateway identity outside the pins fails the key custody chain of the
// canonical report.
func TestPhalaCloudCanonical_PinsDecideCustody(t *testing.T) {
	env := loadFixture(t, "phalacloud_aci")
	raw, err := phalacloud.ParseAttestationResponse(context.Background(), env.entries[0].Body)
	if err != nil {
		t.Fatalf("parse fixture report: %v", err)
	}
	at := fixtureVerificationTime(&env)
	if r := aci.VerifyKeyset(raw, at, aci.GatewayPins()); r == nil || !r.CustodyChainValid {
		t.Fatalf("custody with the gateway pins: %+v", r)
	}
	pins := aci.GatewayPins()
	other := withIdentities(pins, func(id aci.GatewayIdentity) aci.GatewayIdentity {
		id.KMSRoot = "03" + strings.Repeat("11", 32)
		return id
	})
	if r := aci.VerifyKeyset(raw, at, other); r == nil || r.CustodyChainValid {
		t.Fatalf("custody with another KMS root passed: %+v", r)
	}
	if r := aci.VerifyKeyset(raw, at, crossPairs(pins)); r == nil || r.CustodyChainValid {
		t.Fatalf("custody with the root of another pair passed: %+v", r)
	}
}

// TestVerifyRun_PhalaCloudRapid_Fixture replays a live capture of
// 2026-12-16 of the canonical ACI/1 report of rapid.inference.phala.com,
// which runs the private-ai-gateway on dstack-0.6.7 with the Fast Ethereum
// KMS, through verify.Run with the production policy. Its MRConfigID has
// version 3, its MRTD is that of the dstack-0.6.7 gateway, and its key
// custody chain ends at the Fast Ethereum KMS root for app 62cd9121....
func TestVerifyRun_PhalaCloudRapid_Fixture(t *testing.T) {
	env := loadFixture(t, "phalacloud_aci_rapid")
	if !strings.HasPrefix(env.entries[0].URL, "https://rapid.inference.phala.com"+aci.CanonicalPath+"?nonce=") {
		t.Fatalf("first request %q is not the canonical report", env.entries[0].URL)
	}
	cfg, cp := buildVerifyRunConfig(env.manifest.Provider, "https://rapid.inference.phala.com")
	cp.E2EE = true
	report, err := verify.Run(context.Background(), &verify.Options{
		Config:           cfg,
		Provider:         cp,
		ProviderName:     env.manifest.Provider,
		ModelName:        env.manifest.Model,
		Client:           env.client,
		Nonce:            env.nonce,
		CapturedE2EE:     fixtureE2EEResult(env.manifest.E2EE),
		VerificationTime: fixtureVerificationTime(&env),
	})
	if err != nil {
		t.Fatalf("verify.Run: %v", err)
	}
	logReportScore(t, report)
	assertPhalaSuiteSelection(t, report)
	assertGatewayComponents(t, report)
	assertMustPass(t, report, []string{
		"aci_key_custody",
		"aci_keyset_binding",
		"aci_session_verified",
		"gateway_tee_measurement",
		"gateway_tee_boot_config",
		"gateway_tee_reportdata_binding",
		"gateway_compose_binding",
		"gateway_event_log_integrity",
		"tls_key_binding",
	})
	if f := findFactor(t, report, "aci_key_custody"); !strings.Contains(f.Detail, "026f8ca0d039b0b1") || !strings.Contains(f.Detail, "62cd912177da86a5") {
		t.Errorf("aci_key_custody = %q, want the Fast Ethereum KMS root and app 62cd9121", f.Detail)
	}
	if f := findFactor(t, report, "gateway_compose_binding"); !strings.Contains(f.Detail, "MRConfigID (version 3)") || !f.Enforced {
		t.Errorf("gateway_compose_binding = %q enforced=%v, want an enforced version 3 binding", f.Detail, f.Enforced)
	}
	raw, err := phalacloud.ParseAttestationResponse(context.Background(), env.entries[0].Body)
	if err != nil {
		t.Fatalf("parse fixture report: %v", err)
	}
	tdx := attestation.VerifyTDXQuoteOffline(context.Background(), raw.GatewayIntelQuote, fixtureVerificationTime(&env))
	if tdx.ParseErr != nil || tdx.MRConfigID[0] != 3 {
		t.Fatalf("gateway quote: parse err %v, MRConfigID %x; want version 3", tdx.ParseErr, tdx.MRConfigID)
	}
}

// The rapid gateway's custody chain ends at the Fast Ethereum KMS root for
// app 62cd9121.... The root is not accepted with the app id of another
// pair: a list that pairs it only with the Base app, and the Base root with
// the rapid app, refuses the chain.
func TestPhalaCloudRapid_PinsDecideCustody(t *testing.T) {
	env := loadFixture(t, "phalacloud_aci_rapid")
	raw, err := phalacloud.ParseAttestationResponse(context.Background(), env.entries[0].Body)
	if err != nil {
		t.Fatalf("parse fixture report: %v", err)
	}
	at := fixtureVerificationTime(&env)
	if r := aci.VerifyKeyset(raw, at, aci.GatewayPins()); r == nil || !r.CustodyChainValid {
		t.Fatalf("custody with the gateway pins: %+v", r)
	}
	const (
		rootEth    = "026f8ca0d039b0b110583a126420fbc738c5bea4870175a2247f8ea22044635bee"
		rootBase   = "02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721"
		appRapid   = "62cd912177da86a54a98a01cab6a5425c96eb127"
		appBaseNov = "89c51ab856bee41efe78c40309a4deb277a02a0f"
	)
	cross := aci.Pins{Identities: []aci.GatewayIdentity{
		{KMSRoot: rootEth, AppID: appBaseNov},
		{KMSRoot: rootBase, AppID: appRapid},
	}}
	if r := aci.VerifyKeyset(raw, at, cross); r == nil || r.CustodyChainValid {
		t.Fatalf("custody with crossed pairs passed: %+v", r)
	}
	if r := aci.VerifyKeyset(raw, at, crossPairs(aci.GatewayPins())); r == nil || r.CustodyChainValid {
		t.Fatalf("custody with the root of another pair passed: %+v", r)
	}
}

func assertGatewayComponents(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()
	f := findFactor(t, report, attestation.FactorComponentRecognition)
	if f.Status != attestation.Fail || f.Enforced {
		t.Fatalf("component recognition status=%v enforced=%t", f.Status, f.Enforced)
	}
	for _, part := range []string{"no attested model", "7 gateway component(s) recognized"} {
		if !strings.Contains(f.Detail, part) {
			t.Errorf("component detail %q missing %q", f.Detail, part)
		}
	}
}

// A successful historical v2 exchange cannot authorize a new request
// under a keyset that requires v2.1.
func assertPhalaSuiteSelection(t *testing.T, report *attestation.VerificationReport) {
	t.Helper()
	if report.Blocked() || report.ACI == nil || report.ACI.V2Permitted || len(report.ACI.V21Key) != 64 || report.ACI.V21KeyID == "" || report.ValidateACISuite() != nil {
		t.Fatalf("expected a verified canonical v2.1 selection, blocked factors %v", report.BlockedFactors())
	}
	if f := findFactor(t, report, attestation.FactorACIX25519Derivation); f.Status != attestation.Fail || f.Enforced {
		t.Error("missing X25519 derivation gap")
	}
	for _, name := range []string{attestation.FactorE2EEUsable, attestation.FactorACIReceiptVerified} {
		if f := findFactor(t, report, name); f.Status != attestation.Skip {
			t.Errorf("%s: historical v2 evidence produced %s", name, f.Status)
		}
	}
}
