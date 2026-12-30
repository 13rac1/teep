package attestation

import (
	"errors"
	"fmt"
	"time"
)

// AdmissionPolicy configures the attestation-layer invariants required to
// admit a verification report for live inference or probing.
//
// Callers retain cryptographic key parsing (such as Ed25519/X25519 or
// secp256k1 point validation) so internal/attestation does not import
// internal/e2ee.
type AdmissionPolicy struct {
	Force              bool
	RequireE2EE        bool
	RequireKeyBinding  bool // Requires ReportDataBindingPassed and ValidateCompatibilityKey.
	RequireACISuite    bool // Requires ValidateACISuite (canonical ACI/1 suite check).
	RequireTLSIdentity bool // Requires verified TransportIdentity matching ExpectedAuthority.
	ExpectedProvider   string
	ExpectedModel      string
	ExpectedAuthority  string
}

// Admit checks all attestation-layer admission invariants on report at now:
// provider and model matching, policy enforcement blocking (unless Force),
// NRAS admission time validity (when admission is non-zero), ACI/1 keyset
// expiry (when now is non-zero), canonical ACI suite selection, TLS transport
// identity and authority binding, REPORTDATA key binding, and compatibility
// keyset/custody checks.
func Admit(report *VerificationReport, admission AdmissionTime, policy AdmissionPolicy, now time.Time) error {
	if report == nil {
		return errors.New("attestation report is nil")
	}
	if policy.ExpectedProvider != "" && report.Provider != policy.ExpectedProvider {
		return errors.New("authorization report does not match provider and model")
	}
	if policy.ExpectedModel != "" && report.Model != policy.ExpectedModel {
		return errors.New("authorization report does not match provider and model")
	}
	if report.Blocked() && !policy.Force {
		return errors.New("authorization report is blocked")
	}
	if err := admission.Check(now); err != nil {
		return err
	}
	if !now.IsZero() && report.ACIKeysetExpired(now) {
		if report.ACI == nil || report.ACI.KeysetNotAfter <= 0 {
			return errors.New("the ACI/1 keyset has no valid not_after")
		}
		return fmt.Errorf("the ACI/1 keyset not_after %d passed before publication", report.ACI.KeysetNotAfter)
	}
	if policy.RequireACISuite {
		if err := report.ValidateACISuite(); err != nil {
			return err
		}
	}
	if policy.RequireTLSIdentity {
		identity, err := report.TransportIdentity()
		if err != nil {
			return err
		}
		if policy.ExpectedAuthority != "" && identity.Authority() != policy.ExpectedAuthority {
			return errors.New("authorization authority does not match route")
		}
	}
	if policy.RequireE2EE || policy.RequireKeyBinding {
		if !report.ReportDataBindingPassed() {
			return errors.New("attestation does not authenticate the model key")
		}
		if err := report.ValidateCompatibilityKey(); err != nil {
			return err
		}
	}
	return nil
}
