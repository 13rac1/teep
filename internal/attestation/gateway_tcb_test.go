package attestation

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/pcs"
)

func TestGatewayTDXCollateral(t *testing.T) {
	invalid := errors.New("unavailable")
	for _, tc := range []struct {
		name                string
		gateway             TDXVerifyResult
		current, revocation Status
	}{
		{"current", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusUpToDate}, Pass, Pass},
		{"outdated", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusOutOfDate}, Fail, Pass},
		{"configuration", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusConfigurationNeeded}, Fail, Pass},
		{"hardening", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusSwHardeningNeeded}, Fail, Pass},
		{"revoked", TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusRevoked}, Fail, Fail},
		{"missing", TDXVerifyResult{}, Fail, Fail},
		{"unknown", TDXVerifyResult{TcbStatus: "unknown"}, Fail, Fail},
		{"parse", TDXVerifyResult{ParseErr: invalid}, Fail, Fail},
		{"fetch", TDXVerifyResult{CollateralErr: invalid}, Fail, Fail},
		{"invalid", TDXVerifyResult{CollateralErr: invalid, TcbStatus: pcs.TcbComponentStatusUpToDate}, Fail, Fail},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := &TDXVerifyResult{TcbStatus: pcs.TcbComponentStatusUpToDate}
			if tc.current == Pass {
				model.TcbStatus = pcs.TcbComponentStatusRevoked
			}
			for _, allowed := range []bool{false, true} {
				in := &ReportInput{Raw: &RawAttestation{}, TDX: model, GatewayTDX: &tc.gateway}
				if allowed {
					in.AllowFail = []string{FactorGWTCBCurrent, FactorGWTCBNotRevoked}
				}
				report := BuildReport(in)
				checks := &VerificationReport{}
				for name, want := range map[string]Status{FactorGWTCBCurrent: tc.current, FactorGWTCBNotRevoked: tc.revocation} {
					f := findFactor(t, report, name)
					if f.Status != want || f.Enforced == allowed {
						t.Errorf("%s status=%v enforced=%t", name, f.Status, f.Enforced)
					}
					checks.Factors = append(checks.Factors, f)
				}
				if checks.Blocked() != (!allowed && tc.current == Fail) {
					t.Error("unexpected gateway admission")
				}
			}
		})
	}
}

func TestGatewaySEVTCB(t *testing.T) {
	in := &ReportInput{GatewaySEV: &SEVVerifyResult{}}
	assertSingleFactor(t, evalGatewayTCBCurrent(in), Pass)
	assertSingleFactor(t, evalGatewayTCBNotRevoked(in), Pass)
	in.GatewaySEV.TCBErr = errors.New("below minimum")
	assertSingleFactor(t, evalGatewayTCBCurrent(in), Fail)
	assertSingleFactor(t, evalGatewayTCBNotRevoked(in), Fail)
}

func TestGatewayVerificationMode(t *testing.T) {
	quote := realTDXQuoteHex()
	in := &ReportInput{GatewayTDX: VerifyTDXQuoteOffline(t.Context(), quote, time.Time{})}
	assertSingleFactor(t, evalGatewayTCBCurrent(in), Skip)
	assertSingleFactor(t, evalGatewayTCBNotRevoked(in), Skip)
	in.GatewayTDX = VerifyTDXQuoteOnline(t.Context(), quote, &noopGetter{}, time.Time{})
	if in.GatewayTDX.CollateralErr == nil {
		t.Fatal("missing collateral error")
	}
	assertSingleFactor(t, evalGatewayTCBCurrent(in), Fail)
	assertSingleFactor(t, evalGatewayTCBNotRevoked(in), Fail)
}
