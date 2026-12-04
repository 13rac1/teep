package staple

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/jsonstrict"
	"github.com/13rac1/teep/internal/provider/chutes"
	"github.com/google/go-tdx-guest/pcs"
)

type chutesStaple struct {
	Instance string `json:"instance_id"`
	Key      string `json:"e2e_pubkey"`
	Nonce    string `json:"nonce"`
	Evidence struct {
		Cert      []byte `json:"certificate"`
		Signature []byte `json:"signature"`
		Body      []byte `json:"attested_body"`
		Instance  string `json:"instance_id,omitempty"`
	} `json:"evidence"`
}

type signedEvidence struct {
	Nonce    string `json:"nonce"`
	Evidence struct {
		Quote    []byte `json:"quote,omitempty"`
		TDXQuote []byte `json:"tdx_quote,omitempty"`
		GPUs     string `json:"nvtrust_evidence"`
	} `json:"evidence"`
}

func (s *chutesStaple) open(now time.Time) (*signedEvidence, *x509.Certificate, attestation.Nonce, error) {
	var n attestation.Nonce
	nonce, err := hex.DecodeString(s.Nonce)
	if err != nil || len(nonce) != len(n) || hex.EncodeToString(nonce) != s.Nonce {
		return nil, nil, n, errors.New("invalid gateway challenge")
	}
	copy(n[:], nonce)
	key, err := base64.StdEncoding.Strict().DecodeString(s.Key)
	if err != nil || len(key) != 1184 || base64.StdEncoding.EncodeToString(key) != s.Key || s.Instance == "" || len(s.Instance) > 128 || (s.Evidence.Instance != "" && s.Instance != s.Evidence.Instance) {
		return nil, nil, n, errors.New("missing or inconsistent Chutes instance/key")
	}
	cert, err := x509.ParseCertificate(s.Evidence.Cert)
	if err != nil {
		return nil, nil, n, err
	}
	pk, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, nil, n, errors.New("unusable Chutes evidence signing certificate")
	}
	digest := sha256.Sum256(s.Evidence.Body)
	if err = rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], s.Evidence.Signature); err != nil {
		return nil, nil, n, errors.New("invalid signed Chutes body")
	}
	var signed signedEvidence
	if _, _, err = jsonstrict.Unmarshal(s.Evidence.Body, &signed); err != nil {
		return nil, nil, n, err
	}
	if signed.Nonce != s.Nonce || (len(signed.Evidence.Quote) == 0) == (len(signed.Evidence.TDXQuote) == 0) {
		return nil, nil, n, errors.New("ambiguous quote or gateway challenge mismatch")
	}
	return &signed, cert, n, nil
}

func verifyChutes(ctx context.Context, b []byte, client *http.Client) (string, error) {
	var s chutesStaple
	if _, _, err := jsonstrict.Unmarshal(b, &s); err != nil {
		return "", err
	}
	signed, cert, n, err := s.open(time.Now())
	if err != nil {
		return "", err
	}
	quote := signed.Evidence.TDXQuote
	if quote == nil {
		quote = signed.Evidence.Quote
	}
	q := attestation.VerifyTDXQuoteOnline(ctx, hex.EncodeToString(quote), attestation.NewCollateralGetter(client), time.Time{})
	if err = errors.Join(q.ParseErr, q.CertChainErr, q.SignatureErr, q.CollateralErr); err != nil {
		return "", fmt.Errorf("verify Intel TDX quote: %w", err)
	}
	if q.DebugEnabled || q.TcbStatus != pcs.TcbComponentStatusUpToDate {
		return "", fmt.Errorf("TDX debug=%t, TCB=%s", q.DebugEnabled, q.TcbStatus)
	}
	policy := chutes.DefaultMeasurementPolicy()
	if _, ok := policy.MRTDAllow[hex.EncodeToString(q.MRTD)]; !ok {
		return "", errors.New("unrecognized Chutes MRTD")
	}
	if _, ok := policy.MRSeamAllow[hex.EncodeToString(q.MRSeam)]; !ok {
		return "", errors.New("unrecognized Chutes MRSEAM")
	}
	for i, allowed := range policy.RTMRAllow {
		if len(allowed) > 0 {
			if _, ok := allowed[hex.EncodeToString(q.RTMRs[i][:])]; !ok {
				return "", fmt.Errorf("unrecognized Chutes RTMR%d", i)
			}
		}
	}
	if err := s.bindKeys(q.ReportData, cert, n); err != nil {
		return "", err
	}
	var list struct {
		GPUs []attestation.GPUEvidence `json:"gpus"`
	}
	if err := jsonstrict.ValidateUniqueFields([]byte(signed.Evidence.GPUs)); err != nil {
		return "", err
	}
	unknown, missing, err := jsonstrict.Unmarshal([]byte(`{"gpus":`+signed.Evidence.GPUs+`}`), &list)
	gpus := list.GPUs
	if err != nil || len(unknown) != 0 || len(missing) != 0 || len(gpus) == 0 || len(gpus) > 8 {
		return "", errors.New("invalid signed GPU list")
	}
	seen := make(map[string]bool, len(gpus))
	for _, gpu := range gpus {
		if gpu.Arch == "" || gpu.Arch != gpus[0].Arch || seen[gpu.Certificate] {
			return "", errors.New("inconsistent GPU architecture or repeated certificate")
		}
		seen[gpu.Certificate] = true
	}
	challenge, err := chutes.GPURequesterNonce(n, s.Key)
	if err != nil {
		return "", err
	}
	local := attestation.VerifyNVIDIAGPUDirect(ctx, gpus, n, challenge)
	if err = errors.Join(local.SignatureErr, local.ClaimsErr); err != nil {
		return "", fmt.Errorf("NVIDIA SPDM: %w", err)
	}
	if !local.SignaturesVerified {
		return "", errors.New("not all GPU signatures verified")
	}
	nv := attestation.DefaultNVIDIAVerifier()
	defer nv.Shutdown()
	r := nv.VerifyNRAS(ctx, attestation.GPUEvidenceToEAT(gpus, challenge.Hex()), client)
	if err = errors.Join(r.ClaimsErr, r.SignatureErr); err != nil {
		return "", fmt.Errorf("NVIDIA NRAS: %w", err)
	}
	if !r.OverallResult || r.Nonce != challenge.Hex() || r.Issuer != "https://nras.attestation.nvidia.com" {
		return "", errors.New("NRAS verdict, issuer or nonce mismatch")
	}
	return fmt.Sprintf("Chutes: Intel TDX, ML-KEM key, evidence signer and %d NVIDIA GPU(s) verified; gateway-selected instance %q", len(gpus), s.Instance), nil
}

func (s *chutesStaple) bindKeys(reportData [64]byte, cert *x509.Certificate, n attestation.Nonce) error {
	if _, err := (chutes.ReportDataVerifier{}).VerifyReportData(reportData, &attestation.RawAttestation{SigningKey: s.Key, Nonce: s.Nonce}, n); err != nil {
		return err
	}
	fp := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare(fp[:], reportData[32:]) != 1 {
		return errors.New("quote does not endorse evidence-signing key")
	}
	return nil
}
