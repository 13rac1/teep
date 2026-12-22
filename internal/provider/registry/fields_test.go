package registry

import (
	"errors"
	"reflect"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/config"
	"github.com/13rac1/teep/internal/multi"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/13rac1/teep/internal/provider/nanogpt"
	"github.com/13rac1/teep/internal/provider/nearcloud"
	"github.com/13rac1/teep/internal/provider/neardirect"
	"github.com/13rac1/teep/internal/provider/nearroute"
	"github.com/13rac1/teep/internal/provider/phalacloud"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	"github.com/13rac1/teep/internal/provider/venice"
)

// testBaseURLs holds a valid base URL for each provider that construction
// accepts.
var testBaseURLs = map[string]string{
	"venice":           "https://api.venice.ai",
	"neardirect":       "https://completions.near.ai",
	"nearcloud":        "https://cloud-api.near.ai",
	"nanogpt":          "https://nano-gpt.com",
	"phalacloud":       "https://api.redpill.ai",
	"chutes":           "https://api.chutes.ai",
	"tinfoil_v3_cloud": "https://inference.tinfoil.sh",
}

func newTestProvider(t *testing.T, name string) *provider.Provider {
	t.Helper()
	cp := &config.Provider{Name: name, BaseURL: testBaseURLs[name], APIKey: "test-key", E2EE: true}
	p, err := New(cp, false, attestation.MeasurementPolicy{}, attestation.MeasurementPolicy{})
	if err != nil {
		t.Fatalf("New(%s): %v", name, err)
	}
	return p
}

// fields are the values teep verify reads from a constructed provider.
type fields struct {
	attester    provider.Attester
	gatewayRD   provider.ReportDataVerifier
	chatPath    string
	tlsBinding  bool
	e2eeTest    provider.E2EETestKind
	unprobed    func(string) (string, bool)
	noSupply    bool
	inapplicKey string // a factor that the provider lists as inapplicable
}

var wantFields = map[string]fields{
	"venice": {attester: &venice.Attester{}, gatewayRD: venice.ReportDataVerifier{}, chatPath: "/api/v1/chat/completions",
		e2eeTest: provider.E2EETestVenice, unprobed: provider.NoUnprobedModels},
	"neardirect": {attester: &neardirect.Attester{}, chatPath: "/v1/chat/completions", tlsBinding: true,
		unprobed: nearroute.UnprobedKind},
	"nearcloud": {attester: &nearcloud.Attester{}, gatewayRD: nearcloud.GatewayReportDataVerifier{}, chatPath: "/v1/chat/completions",
		tlsBinding: true, unprobed: nearroute.UnprobedKind},
	"nanogpt": {attester: &nanogpt.Attester{}, gatewayRD: venice.ReportDataVerifier{}, chatPath: "/v1/chat/completions",
		e2eeTest: provider.E2EETestACIv2, unprobed: provider.NoUnprobedModels},
	"phalacloud": {attester: &phalacloud.Attester{}, gatewayRD: aci.StatementReportDataVerifier{}, chatPath: "/v1/chat/completions",
		tlsBinding: true, e2eeTest: provider.E2EETestACIv2, unprobed: phalacloud.UnprobedKind},
	"chutes": {attester: &chutes.Attester{}, chatPath: "/v1/chat/completions", e2eeTest: provider.E2EETestChutes,
		unprobed: provider.NoUnprobedModels, noSupply: true, inapplicKey: "compose_binding"},
	"tinfoil_v3_cloud": {attester: &tinfoil.Attester{}, chatPath: "/v1/chat/completions", tlsBinding: true,
		unprobed: tinfoil.UnprobedKind, inapplicKey: "compose_binding"},
}

// Construction sets the fields that teep verify reads, for every provider.
func TestNewSetsVerifyFields(t *testing.T) {
	for name, want := range wantFields {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, name)
			if reflect.TypeOf(p.Attester) != reflect.TypeOf(want.attester) {
				t.Errorf("Attester = %T, want %T", p.Attester, want.attester)
			}
			if p.ReportDataVerifier == nil {
				t.Error("ReportDataVerifier = nil")
			}
			if p.GatewayReportDataVerifier != want.gatewayRD {
				t.Errorf("GatewayReportDataVerifier = %#v, want %#v", p.GatewayReportDataVerifier, want.gatewayRD)
			}
			if p.ChatPath != want.chatPath {
				t.Errorf("ChatPath = %q, want %q", p.ChatPath, want.chatPath)
			}
			if p.UsesTLSBinding != want.tlsBinding {
				t.Errorf("UsesTLSBinding = %v, want %v", p.UsesTLSBinding, want.tlsBinding)
			}
			if p.E2EETest != want.e2eeTest {
				t.Errorf("E2EETest = %d, want %d", p.E2EETest, want.e2eeTest)
			}
			if p.UnprobedModels == nil ||
				reflect.ValueOf(p.UnprobedModels).Pointer() != reflect.ValueOf(want.unprobed).Pointer() {
				t.Error("UnprobedModels is not the provider's table")
			}
			if p.SupplyChainPolicy == nil || p.SupplyChainPolicy.IsNoSupplyChainSurface() != want.noSupply {
				t.Errorf("SupplyChainPolicy = %v, want the no-supply-chain sentinel: %v", p.SupplyChainPolicy, want.noSupply)
			}
			if !want.noSupply && len(p.SupplyChainPolicy.Images) == 0 {
				t.Error("SupplyChainPolicy has no images")
			}
			if p.Inapplicable == nil {
				t.Error("Inapplicable = nil")
			}
			if _, ok := p.Inapplicable[want.inapplicKey]; want.inapplicKey != "" && !ok {
				t.Errorf("Inapplicable does not list %q", want.inapplicKey)
			}
		})
	}
}

// A NanoGPT format without a REPORTDATA scheme gets no verifier, so the
// factor fails with that cause.
func TestNew_NanoGPTUnknownReportDataFormat(t *testing.T) {
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatTinfoil, SigningKey: "k"}
	_, err := newTestProvider(t, "nanogpt").ReportDataVerifier.VerifyReportData([64]byte{}, raw, attestation.NewNonce())
	if !errors.Is(err, multi.ErrNoVerifier) {
		t.Fatalf("err = %v, want multi.ErrNoVerifier", err)
	}
}
