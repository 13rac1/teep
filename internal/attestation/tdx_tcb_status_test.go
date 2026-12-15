package attestation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	tdxverify "github.com/google/go-tdx-guest/verify"
	"google.golang.org/protobuf/proto"
)

// tdxTestRootCRLURL is the CRL distribution point of the test root CA.
const tdxTestRootCRLURL = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"

// syntheticTDX is a TDX quote and Intel PCS collateral signed by a test PKI
// instead of Intel's. The quote is the real fixture quote with its
// attestation key, QE report signature, PCK certificate chain and quote
// signature replaced, so its body, QE report and PCK extensions keep real
// values.
type syntheticTDX struct {
	quote     *pb.QuoteV4
	roots     *x509.CertPool
	responses map[string]tdxTestResponse
}

type tdxTestResponse struct {
	header map[string][]string
	body   []byte
}

func (s *syntheticTDX) Get(u string) (header map[string][]string, body []byte, err error) {
	return s.GetContext(context.Background(), u)
}

func (s *syntheticTDX) GetContext(_ context.Context, u string) (header map[string][]string, body []byte, err error) {
	r, ok := s.responses[u]
	if !ok {
		return nil, nil, fmt.Errorf("no test response for %s", u)
	}
	return r.header, r.body, nil
}

func tdxTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func tdxTestCert(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func tdxTestCRL(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, now time.Time) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(30 * 24 * time.Hour),
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// tdxRawSignature signs SHA-256 of msg and returns r||s, 32 bytes each, the
// form that quotes and PCS responses carry.
func tdxRawSignature(t *testing.T, key *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return out
}

func pemCerts(certs ...*x509.Certificate) []byte {
	out := make([]byte, 0, 1024*len(certs))
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func issuerChainHeader(phrase string, certs ...*x509.Certificate) map[string][]string {
	return map[string][]string{phrase: {url.QueryEscape(string(pemCerts(certs...)))}}
}

// signedPCSBody returns {"<member>":<value>,"signature":"<hex>"} with value
// signed by key, as Intel PCS serves TCB info and QE identity.
func signedPCSBody(t *testing.T, member string, value any, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	sig := hex.EncodeToString(tdxRawSignature(t, key, raw))
	return []byte(`{"` + member + `":` + string(raw) + `,"signature":"` + sig + `"}`)
}

func tdxComponents(svn byte) []map[string]any {
	out := make([]map[string]any, 16)
	for i := range out {
		out[i] = map[string]any{"svn": svn}
	}
	return out
}

// newSyntheticTDX builds the test PKI, re-signs the fixture quote with it and
// serves TCB info that rates the quote's platform TCB platformStatus and its
// TDX module UpToDate. A level above the quote's SVNs comes first, so the
// quote matches the second level, as a platform behind the latest TCB does.
func newSyntheticTDX(t *testing.T, now time.Time, platformStatus string) *syntheticTDX {
	t.Helper()
	parsed, err := tdxabi.QuoteToProto(realTDXQuoteRaw)
	if err != nil {
		t.Fatal(err)
	}
	quote := proto.Clone(parsed.(*pb.QuoteV4)).(*pb.QuoteV4)
	realChain, err := tdxverify.ExtractChainFromQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	exts, err := pcs.PckCertificateExtensions(realChain.PCKCertificate)
	if err != nil {
		t.Fatal(err)
	}

	rootKey, interKey, pckKey, signKey, attKey := tdxTestKey(t), tdxTestKey(t), tdxTestKey(t), tdxTestKey(t), tdxTestKey(t)
	validity := func(serial int64, cn string) x509.Certificate {
		return x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn, Organization: []string{"Intel Corporation"}},
			NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		}
	}
	rootTmpl := validity(1, "Intel SGX Root CA")
	rootTmpl.IsCA, rootTmpl.BasicConstraintsValid = true, true
	rootTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootTmpl.CRLDistributionPoints = []string{tdxTestRootCRLURL}
	root := tdxTestCert(t, &rootTmpl, &rootTmpl, &rootKey.PublicKey, rootKey)

	interTmpl := validity(2, "Intel SGX PCK Platform CA")
	interTmpl.IsCA, interTmpl.BasicConstraintsValid, interTmpl.MaxPathLenZero = true, true, true
	interTmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	inter := tdxTestCert(t, &interTmpl, root, &interKey.PublicKey, rootKey)

	// The PCK certificate keeps the real certificate's extensions, among
	// them the SGX extension with FMSPC, PCEID and SVNs, except the
	// authority key identifier, which names the test intermediate.
	pckTmpl := validity(3, "Intel SGX PCK Certificate")
	for _, e := range realChain.PCKCertificate.Extensions {
		if !e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}) {
			pckTmpl.ExtraExtensions = append(pckTmpl.ExtraExtensions, e)
		}
	}
	pck := tdxTestCert(t, &pckTmpl, inter, &pckKey.PublicKey, interKey)

	signTmpl := validity(4, "Intel SGX TCB Signing")
	signTmpl.KeyUsage = x509.KeyUsageDigitalSignature
	tcbSigner := tdxTestCert(t, &signTmpl, root, &signKey.PublicKey, rootKey)

	// Re-sign the quote: attestation key, QE report data and signature, PCK
	// chain, quote signature.
	signed := quote.GetSignedData()
	attPub := make([]byte, 64)
	attKey.X.FillBytes(attPub[:32])
	attKey.Y.FillBytes(attPub[32:])
	signed.EcdsaAttestationKey = attPub
	qe := signed.GetCertificationData().GetQeReportCertificationData()
	reportData := sha256.Sum256(append(append([]byte{}, attPub...), qe.GetQeAuthData().GetData()...))
	qe.QeReport.ReportData = append(reportData[:], make([]byte, 32)...)
	rawReport, err := tdxabi.EnclaveReportToAbiBytes(qe.GetQeReport())
	if err != nil {
		t.Fatal(err)
	}
	qe.QeReportSignature = tdxRawSignature(t, pckKey, rawReport)
	chain := pemCerts(pck, inter, root)
	qe.PckCertificateChainData.PckCertChain = chain
	qe.PckCertificateChainData.Size = uint32(len(chain))
	body := quote.GetTdQuoteBody()
	// A TDX module version in TEE_TCB_SVN[1] makes the verifier also match
	// a TDX module identity; the fixture quote has none.
	teeTcbSvn := body.GetTeeTcbSvn()
	teeTcbSvn[1] = 3
	header, err := tdxabi.HeaderToAbiBytes(quote.GetHeader())
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := tdxabi.TdQuoteBodyToAbiBytes(body)
	if err != nil {
		t.Fatal(err)
	}
	signed.Signature = tdxRawSignature(t, attKey, append(header, bodyBytes...))

	zeros := func(n int) string { return hex.EncodeToString(make([]byte, n)) }
	seamAttrs := zeros(len(body.GetSeamAttributes()))
	mrSignerSeam := hex.EncodeToString(body.GetMrSignerSeam())
	tcbDate := now.Add(-90 * 24 * time.Hour).Format(time.RFC3339)
	tcbInfo := map[string]any{
		"id": "TDX", "version": 3, "issueDate": now.Add(-time.Hour), "nextUpdate": now.Add(30 * 24 * time.Hour),
		"fmspc": exts.FMSPC, "pceId": exts.PCEID, "tcbType": 0, "tcbEvaluationDataNumber": 20,
		"tdxModule": map[string]any{"mrsigner": mrSignerSeam, "attributes": seamAttrs, "attributesMask": seamAttrs},
		"tdxModuleIdentities": []map[string]any{{
			"id": "TDX_" + hex.EncodeToString(teeTcbSvn[1:2]), "mrsigner": mrSignerSeam,
			"attributes": seamAttrs, "attributesMask": seamAttrs,
			"tcbLevels": []map[string]any{{"tcb": map[string]any{"isvsvn": 0}, "tcbDate": tcbDate, "tcbStatus": "UpToDate"}},
		}},
		"tcbLevels": []map[string]any{
			{"tcb": map[string]any{"sgxtcbcomponents": tdxComponents(255), "pcesvn": 65535, "tdxtcbcomponents": tdxComponents(255)},
				"tcbDate": now.Format(time.RFC3339), "tcbStatus": "UpToDate"},
			{"tcb": map[string]any{"sgxtcbcomponents": tdxComponents(0), "pcesvn": 0, "tdxtcbcomponents": tdxComponents(0)},
				"tcbDate": tcbDate, "tcbStatus": platformStatus},
		},
	}
	report := qe.GetQeReport()
	qeIdentity := map[string]any{
		"id": "TD_QE", "version": 2, "issueDate": now.Add(-time.Hour), "nextUpdate": now.Add(30 * 24 * time.Hour),
		"tcbEvaluationDataNumber": 20, "miscselect": zeros(4), "miscselectMask": zeros(4),
		"attributes": zeros(len(report.GetAttributes())), "attributesMask": zeros(len(report.GetAttributes())),
		"mrsigner": hex.EncodeToString(report.GetMrSigner()), "isvprodid": report.GetIsvProdId(),
		"tcbLevels": []map[string]any{{"tcb": map[string]any{"isvsvn": 0}, "tcbDate": tcbDate, "tcbStatus": "UpToDate"}},
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &syntheticTDX{quote: quote, roots: roots, responses: map[string]tdxTestResponse{
		pcs.TcbInfoURL(exts.FMSPC): {issuerChainHeader(pcs.TcbInfoIssuerChainPhrase, tcbSigner, root), signedPCSBody(t, "tcbInfo", tcbInfo, signKey)},
		pcs.QeIdentityURL():        {issuerChainHeader(pcs.SgxQeIdentityIssuerChainPhrase, tcbSigner, root), signedPCSBody(t, "enclaveIdentity", qeIdentity, signKey)},
		pcs.PckCrlURL("platform"):  {issuerChainHeader(pcs.SgxPckCrlIssuerChainPhrase, inter, root), tdxTestCRL(t, inter, interKey, now)},
		tdxTestRootCRLURL:          {nil, tdxTestCRL(t, root, rootKey, now)},
	}}
}

// TestPinnedTDXVerifierRefusesOutOfDatePlatformTCB checks the pinned
// go-tdx-guest with the collateral options that VerifyTDXQuoteOnline uses,
// with a test root in place of Intel's. When TEE_TCB_SVN[1] is not 0, a
// revision that returns only the TDX module's TCB level passes a quote whose
// platform TCB level is not UpToDate, and teep then reads the module level
// (VerifyTDXQuoteOnline), so the platform status is checked only inside
// TdxQuoteContext. The pinned revision must refuse every platform status
// other than UpToDate: OutOfDate with ErrTdxTcbStatus, the others as a
// failed TCB status check. The UpToDate case shows that the synthetic quote
// and collateral pass every other check.
func TestPinnedTDXVerifierRefusesOutOfDatePlatformTCB(t *testing.T) {
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	const statusCheckFailed = "failed TCB status check"
	for _, tc := range []struct {
		platformStatus string
		wantErr        string
	}{
		{"UpToDate", ""},
		{"OutOfDate", tdxverify.ErrTdxTcbStatus.Error()},
		{"Revoked", statusCheckFailed},
		{"SWHardeningNeeded", statusCheckFailed},
		{"ConfigurationNeeded", statusCheckFailed},
		{"OutOfDateConfigurationNeeded", statusCheckFailed},
	} {
		t.Run(tc.platformStatus, func(t *testing.T) {
			s := newSyntheticTDX(t, now, tc.platformStatus)
			err := tdxverify.TdxQuoteContext(t.Context(), s.quote, &tdxverify.Options{
				GetCollateral:    true,
				CheckRevocations: true,
				Getter:           s,
				TrustedRoots:     s.roots,
				Now:              tdxTimeSet(now),
			})
			// go-tdx-guest wraps ErrTdxTcbStatus with %v, not %w, so
			// errors.Is cannot find it; the test matches its text.
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("TdxQuoteContext: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("TdxQuoteContext accepted a quote whose platform TCB level is %s", tc.platformStatus)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("TdxQuoteContext: err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
