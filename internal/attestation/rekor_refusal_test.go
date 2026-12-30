package attestation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// newRekorTLSServer starts a TLS test server and returns a Rekor client that
// trusts it. The handler serves every Rekor path.
func newRekorTLSServer(t *testing.T, h http.HandlerFunc) *RekorClient {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	return NewRekorClientWithBase(ts.URL, ts.Client())
}

func TestFetchRekorUUIDsRefusesMalformedJSON(t *testing.T) {
	rc := newRekorTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"not":"an array"}`))
	})
	_, err := rc.fetchRekorUUIDs(context.Background(), testDigest)
	if err == nil || !strings.Contains(err.Error(), "decode UUIDs") {
		t.Fatalf("err = %v, want decode UUIDs error", err)
	}
}

func TestFetchRekorUUIDsRefusesHTTPStatus(t *testing.T) {
	rc := newRekorTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
	})
	_, err := rc.fetchRekorUUIDs(context.Background(), testDigest)
	if err == nil || !strings.Contains(err.Error(), "HTTP 429") {
		t.Fatalf("err = %v, want HTTP 429 error", err)
	}
}

func TestFetchRekorUUIDsRefusesTruncatedBody(t *testing.T) {
	rc := newRekorTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		truncatedBody(w, `["abc"`)
	})
	_, err := rc.fetchRekorUUIDs(context.Background(), testDigest)
	if err == nil || !strings.Contains(err.Error(), "read response") {
		t.Fatalf("err = %v, want read response error", err)
	}
}

func TestFetchRekorUUIDsRefusesOversizedBody(t *testing.T) {
	// A valid JSON array that is larger than the 1 MiB read limit. The client
	// refuses the body at the limit, before it decodes the UUIDs.
	rc := newRekorTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Repeat(" ", 2<<20) + `"late-uuid"]`))
	})
	uuids, err := rc.fetchRekorUUIDs(context.Background(), testDigest)
	if err == nil || !strings.Contains(err.Error(), "exceeds 1048576 bytes") || uuids != nil {
		t.Fatalf("err = %v, uuids = %v, want a size error and no UUIDs", err, uuids)
	}
}

func TestFetchRekorRefusesInvalidBaseURL(t *testing.T) {
	// A control character in the URL makes request construction fail before
	// any network use.
	rc := NewRekorClientWithBase("https://rekor.invalid\x7f", http.DefaultClient)
	var urlErr *url.Error
	if _, err := rc.fetchRekorUUIDs(context.Background(), testDigest); !errors.As(err, &urlErr) {
		t.Errorf("fetchRekorUUIDs err = %v, want a *url.Error", err)
	}
	urlErr = nil
	if _, err := rc.fetchRekorEntry(context.Background(), "uuid"); !errors.As(err, &urlErr) {
		t.Errorf("fetchRekorEntry err = %v, want a *url.Error", err)
	}
}

func TestFetchRekorEntryRefusesBadResponses(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"not an array", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"a":1}`))
		}, "decode entries array"},
		{"empty array", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[]`))
		}, "empty entries response"},
		{"entry is not an object", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[{"uuid":"a string"}]`))
		}, "decode entry object"},
		{"truncated body", func(w http.ResponseWriter, _ *http.Request) {
			truncatedBody(w, `[{"uuid":`)
		}, "read response"},
		{"http status", func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusBadGateway)
		}, "502"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := newRekorTLSServer(t, tt.handler)
			entry, err := rc.fetchRekorEntry(context.Background(), "uuid")
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("entry = %v, err = %v, want error containing %q", entry, err, tt.want)
			}
			if entry != nil {
				t.Errorf("entry = %v, want nil on error", entry)
			}
		})
	}
}

func TestFetchRekorProvenanceReportsEntryDecodeError(t *testing.T) {
	// The index lookup succeeds and the entry body is malformed. The result
	// must carry the error and must not report a verified entry.
	rc := newRekorTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/index/retrieve" {
			_, _ = w.Write([]byte(`["u1"]`))
			return
		}
		_, _ = w.Write([]byte(`[{"u1":"not an object"}]`))
	})
	prov := rc.FetchRekorProvenance(context.Background(), testDigest)
	if prov.Err == nil || !strings.Contains(prov.Err.Error(), "decode entry object") {
		t.Fatalf("Err = %v, want decode entry object", prov.Err)
	}
	if prov.SignatureVerified || prov.InclusionVerified || prov.HasCert {
		t.Errorf("provenance reports verification after a decode failure: %+v", prov)
	}
}

func TestParseFulcioProvenanceRefusesNonPEM(t *testing.T) {
	prov, err := parseFulcioProvenance([]byte("not pem"))
	if err == nil || !strings.Contains(err.Error(), "no PEM block found") {
		t.Fatalf("prov = %v, err = %v, want no PEM block found", prov, err)
	}
}

func TestRekorMatchesImagePolicyRefusesNil(t *testing.T) {
	if rekorMatchesImagePolicy(nil, &ImageProvenance{}) {
		t.Error("nil provenance matched an image policy")
	}
	if rekorMatchesImagePolicy(&RekorProvenance{}, nil) {
		t.Error("nil image policy matched a provenance")
	}
}

func TestVerifySETRefusesBadBase64(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	entry := &rekorEntry{
		Body:         "dGVzdA==",
		Verification: &rekorVerification{SignedEntryTimestamp: "***not-base64***"},
	}
	if err := verifySET(entry, &key.PublicKey); err == nil || !strings.Contains(err.Error(), "decode SET") {
		t.Fatalf("err = %v, want decode SET", err)
	}
}

func TestVerifyInclusionProofRefusesBadEncodings(t *testing.T) {
	good := hex.EncodeToString(make([]byte, 32))
	tests := []struct {
		name  string
		body  string
		root  string
		proof []string
		want  string
	}{
		{"entry body", "***", good, nil, "decode entry body"},
		{"root hash", "dGVzdA==", "zz", nil, "decode root hash"},
		{"proof hash", "dGVzdA==", good, []string{"zz"}, "decode proof hash"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := &rekorEntry{
				Body: tt.body,
				Verification: &rekorVerification{
					InclusionProof: &rekorInclusionProof{
						LogIndex: 0, TreeSize: 2, Hashes: tt.proof, RootHash: tt.root,
					},
				},
			}
			if err := verifyInclusionProof(entry); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestParseRekorPublicKeyRefusesBadKeys(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	tests := []struct {
		name string
		pem  string
		want string
	}{
		{"no PEM", "not pem", "no PEM block"},
		{"garbage DER", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("junk")})), "parse PKIX public key"},
		{"RSA key", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaDER})), "expected *ecdsa.PublicKey"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := NewRekorClient(http.DefaultClient)
			rc.publicKeyPEM = tt.pem
			key, err := rc.parseRekorPublicKey()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("key = %v, err = %v, want %q", key, err, tt.want)
			}
		})
	}
}

// dsseTestBody builds a Rekor DSSE entry body whose envelope holds sig.
func dsseTestBody(sig []byte) []byte {
	return []byte(fmt.Sprintf(
		`{"kind":"dsse","spec":{"content":{"envelope":{"payload":"aGVsbG8=","payloadType":"text/plain","signatures":[{"sig":%q}]}}}}`,
		base64.StdEncoding.EncodeToString(sig)))
}

func TestVerifyDSSESignatureAcceptsValidECDSASignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := selfSignedCert(key)
	if err != nil {
		t.Fatalf("selfSignedCert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	digest := sha256.Sum256(buildPAE("text/plain", []byte("hello")))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("SignASN1: %v", err)
	}
	if err := verifyDSSESignature(dsseTestBody(sig), certPEM); err != nil {
		t.Fatalf("valid signature refused: %v", err)
	}

	// The same signature must fail against a different key's certificate.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherDER, err := selfSignedCert(other)
	if err != nil {
		t.Fatalf("selfSignedCert: %v", err)
	}
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherDER})
	if err := verifyDSSESignature(dsseTestBody(sig), otherPEM); err == nil ||
		!strings.Contains(err.Error(), "ECDSA signature verification failed") {
		t.Fatalf("err = %v, want ECDSA signature verification failed", err)
	}
}

func TestVerifyDSSESignatureRefusesRSAVerifier(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rsa"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	err = verifyDSSESignature(dsseTestBody([]byte("sig")), certPEM)
	if err == nil || !strings.Contains(err.Error(), "unsupported public key type") {
		t.Fatalf("err = %v, want unsupported public key type", err)
	}
}
