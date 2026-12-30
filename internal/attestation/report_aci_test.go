package attestation_test

import (
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
)

func TestBuildReportCarriesACIKeysetNotAfter(t *testing.T) {
	const notAfter = int64(1800000000)

	for _, tc := range []struct {
		name      string
		raw       *attestation.RawAttestation
		wantValid bool
	}{
		{
			name: "compatibility ACI/1 report",
			raw: &attestation.RawAttestation{
				BackendFormat:     attestation.FormatACI1,
				ACIKeysetNotAfter: notAfter,
			},
			wantValid: true,
		},
		{
			name: "canonical ACI/1 report",
			raw: &attestation.RawAttestation{
				BackendFormat:           attestation.FormatACI1,
				ACICanonicalReport:      true,
				ACIWorkloadKeysetDigest: "sha256:abc123",
				ACIKeysetNotAfter:       notAfter,
			},
			wantValid: true,
		},
		{
			name: "non-ACI dstack report",
			raw: &attestation.RawAttestation{
				BackendFormat:     attestation.FormatDstack,
				ACIKeysetNotAfter: notAfter,
			},
			wantValid: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := attestation.BuildReport(&attestation.ReportInput{
				Provider:     "venice",
				Model:        "test-model",
				Raw:          tc.raw,
				Nonce:        attestation.NewNonce(),
				Inapplicable: attestation.DefaultInapplicableFactors(),
			})
			if !tc.wantValid {
				if report.ACI != nil {
					t.Fatalf("non-ACI report unexpectedly populated ACI state: %+v", report.ACI)
				}
				return
			}
			if report.ACI == nil {
				t.Fatal("ACI/1 report missing ACI state")
			}
			if report.ACI.KeysetNotAfter != notAfter {
				t.Fatalf("KeysetNotAfter = %d, want %d", report.ACI.KeysetNotAfter, notAfter)
			}
		})
	}
}

func TestACIKeysetExpiredBoundary(t *testing.T) {
	const notAfter = int64(1800000000)

	tests := []struct {
		name   string
		report *attestation.VerificationReport
		now    time.Time
		want   bool
	}{
		{
			name:   "nil report",
			report: nil,
			now:    time.Unix(notAfter, 0),
			want:   false,
		},
		{
			name:   "non-ACI format",
			report: &attestation.VerificationReport{BackendFormat: attestation.FormatDstack},
			now:    time.Unix(notAfter, 0),
			want:   false,
		},
		{
			name:   "ACI format with nil ACI state",
			report: &attestation.VerificationReport{BackendFormat: attestation.FormatACI1},
			now:    time.Unix(notAfter-1, 0),
			want:   true,
		},
		{
			name: "ACI format with zero not_after",
			report: &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI:           &attestation.ACIReportState{KeysetNotAfter: 0},
			},
			now:  time.Unix(notAfter-1, 0),
			want: true,
		},
		{
			name: "ACI format with negative not_after",
			report: &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI:           &attestation.ACIReportState{KeysetNotAfter: -1},
			},
			now:  time.Unix(notAfter-1, 0),
			want: true,
		},
		{
			name: "one second before not_after",
			report: &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI:           &attestation.ACIReportState{KeysetNotAfter: notAfter},
			},
			now:  time.Unix(notAfter-1, 0),
			want: false,
		},
		{
			name: "exact not_after boundary",
			report: &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI:           &attestation.ACIReportState{KeysetNotAfter: notAfter},
			},
			now:  time.Unix(notAfter, 0),
			want: true,
		},
		{
			name: "one second after not_after",
			report: &attestation.VerificationReport{
				BackendFormat: attestation.FormatACI1,
				ACI:           &attestation.ACIReportState{KeysetNotAfter: notAfter},
			},
			now:  time.Unix(notAfter+1, 0),
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.report.ACIKeysetExpired(tc.now); got != tc.want {
				t.Fatalf("ACIKeysetExpired(%v) = %v, want %v", tc.now, got, tc.want)
			}
		})
	}
}
