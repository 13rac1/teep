// Package staple verifies evidence attached to a recorded TrustedRouter exchange.
// This is post-inference evidence, not a pre-send confidentiality decision.
package staple

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/tinfoil"
	sevabi "github.com/google/go-sev-guest/abi"
)

type tinfoilStaple struct {
	Report struct {
		Format string `json:"format"`
		Body   []byte `json:"body"`
	} `json:"report"`
	Release json.RawMessage `json:"release"`
	Digest  string          `json:"digest"`
	Key     string          `json:"tls_spki_sha256"`
}

func verifyTinfoil(ctx context.Context, b []byte, client *http.Client) (string, error) {
	var s tinfoilStaple
	if _, _, err := jsonstrict.Unmarshal(b, &s); err != nil {
		return "", err
	}
	if s.Report.Format != "https://tinfoil.sh/predicate/sev-snp-guest/v2" {
		return "", errors.New("expected Tinfoil guest v2 SNP report")
	}
	key, err := hex.DecodeString(s.Key)
	if err != nil || len(key) != 32 {
		return "", errors.New("invalid Tinfoil SPKI hash")
	}
	zr, err := gzip.NewReader(bytes.NewReader(s.Report.Body))
	if err != nil {
		return "", err
	}
	defer zr.Close()
	report, err := io.ReadAll(io.LimitReader(zr, sevabi.ReportSize+1))
	if err != nil || len(report) != sevabi.ReportSize {
		return "", errors.New("invalid compressed SNP report")
	}
	r := attestation.VerifySEVReportOnline(ctx, report, tinfoil.NewSEVCertGetter(client))
	if err = errors.Join(r.ParseErr, r.SignatureErr, r.CertChainErr, r.PolicyErr, r.TCBErr); err != nil {
		return "", fmt.Errorf("SNP: %w", err)
	}
	if !r.OnlineVerified || r.DebugEnabled || subtle.ConstantTimeCompare(r.ReportData[:32], key) != 1 {
		return "", errors.New("SNP debug, signature or TLS key binding check failed")
	}
	pred, kind, err := tinfoil.NewSigstoreVerifier(client).VerifyRouterBundle(ctx, s.Digest, s.Release)
	if err != nil {
		return "", err
	}
	if kind != tinfoil.PredicateMultiPlatform {
		return "", errors.New("unexpected Tinfoil release predicate")
	}
	code, err := tinfoil.ParseMultiPlatformPredicate(pred)
	if err != nil {
		return "", err
	}
	if err := tinfoil.CompareMultiPlatformSEVSNP(code, &tinfoil.EnclaveMeasurements{SEVMeasurement: hex.EncodeToString(r.Measurement)}); err != nil {
		return "", err
	}
	return "Tinfoil confidential model router: AMD SNP, Sigstore release measurement and TLS SPKI verified", nil
}
