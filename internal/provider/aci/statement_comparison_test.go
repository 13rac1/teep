package aci_test

import (
	"crypto/subtle"
	"os"
	"testing"

	"github.com/13rac1/teep/internal/attestation"

	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/venice"
)

// The three public endpoints advertised the same keyset. Only the
// canonical statements signed its digest with the client's nonce.
func TestPublicACIStatementComparison(t *testing.T) {
	var digest string
	for i, host := range []string{"api.venice.ai", "tee.redpill.ai", "inference.phala.com"} {
		body, err := os.ReadFile("testdata/statement_comparison/" + host + ".json")
		if err != nil {
			t.Fatal(err)
		}
		sample, raw := aci.StatementInput(t, body)
		if sample.Authority != host {
			t.Fatal("invalid sample", host)
		}
		nonce, err := attestation.ParseNonce(sample.Nonce)
		if err != nil {
			t.Fatal(err)
		}
		q := attestation.VerifyTDXQuoteOffline(t.Context(), sample.Quote, sample.Time)
		if q.ParseErr != nil || q.CertChainErr != nil || q.SignatureErr != nil {
			t.Fatal("invalid quote", host)
		}

		if i == 0 {
			digest = raw.ACIWorkloadKeysetDigest
		} else if subtle.ConstantTimeCompare([]byte(digest), []byte(raw.ACIWorkloadKeysetDigest)) != 1 {
			t.Fatal("different keysets", host)
		}
		// Try both layouts on the signed bytes. Set the format explicitly
		// so the statement verifier tests the digest even for Venice.
		_, compatErr := (venice.ReportDataVerifier{}).VerifyReportData(q.ReportData, raw, nonce)
		raw.ACICanonicalReport = true
		_, statementErr := (aci.StatementReportDataVerifier{}).VerifyReportData(q.ReportData, raw, nonce)
		if (compatErr == nil) != (i == 0) || (statementErr == nil) != (i != 0) {
			t.Fatal("unexpected quote binding", host)
		}
	}
}
