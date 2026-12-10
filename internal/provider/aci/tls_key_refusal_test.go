package aci_test

import (
	"context"
	"crypto/sha256"
	"io"
	"strings"
	"testing"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/e2ee/aciv2test"
	"github.com/13rac1/teep/internal/provider/aci"
)

// keysetTLSDomain is a domain in the keyset of testdata/canonical_report.json.
// keysetTLSKey is the spki_sha256 that the keyset lists for it.
const (
	keysetTLSDomain = "inference.phala.com"
	keysetTLSKey    = "506c4c558fb9e1c9555c773777838196f04ccdaab012709306eddeee85e17775"
)

// TestTLSKeyForDomainRefusesUnboundKey checks that TLSKeyForDomain returns a
// key only when the keyset lists exactly one key for the domain and the
// report's downstream TLS binding names the same domain and key.
func TestTLSKeyForDomainRefusesUnboundKey(t *testing.T) {
	parse := func(t *testing.T, change func(top map[string]any)) *attestation.RawAttestation {
		t.Helper()
		body := canonicalBody(t)
		if change != nil {
			body = mutateCanonical(t, change)
		}
		raw, err := aci.ParseCanonical(context.Background(), body, "phalacloud")
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	bound := func(raw *attestation.RawAttestation) *attestation.RawAttestation {
		raw.ACIDownstreamTLSDomain, raw.ACIDownstreamTLSSPKI = keysetTLSDomain, keysetTLSKey
		return raw
	}

	got, err := aci.TLSKeyForDomain(bound(parse(t, nil)), keysetTLSDomain)
	if err != nil || got != keysetTLSKey {
		t.Fatalf("bound key = %q, %v; want %s", got, err, keysetTLSKey)
	}
	upper := bound(parse(t, nil))
	upper.ACIDownstreamTLSSPKI = strings.ToUpper(keysetTLSKey)
	if got, err := aci.TLSKeyForDomain(upper, keysetTLSDomain); err != nil || got != keysetTLSKey {
		t.Fatalf("uppercase binding = %q, %v; want the lowercase key", got, err)
	}

	for _, tc := range []struct {
		name   string
		raw    func(t *testing.T) *attestation.RawAttestation
		domain string
		want   string
	}{
		{"report is not canonical", func(*testing.T) *attestation.RawAttestation { return &attestation.RawAttestation{} }, keysetTLSDomain, "needs the report of"},
		{"keyset is missing", func(*testing.T) *attestation.RawAttestation {
			return &attestation.RawAttestation{ACICanonicalReport: true}
		}, keysetTLSDomain, "workload keyset not available"},
		{"keyset lists no key for the domain", func(t *testing.T) *attestation.RawAttestation { t.Helper(); return bound(parse(t, nil)) }, "other.example", "lists no TLS key for other.example"},
		{"keyset lists the domain twice", func(t *testing.T) *attestation.RawAttestation {
			t.Helper()
			return bound(parse(t, func(top map[string]any) {
				keys := keysetMap(top)["tls_public_keys"].([]any)
				keysetMap(top)["tls_public_keys"] = append(keys, keys[1])
			}))
		}, keysetTLSDomain, "more than one TLS key for " + keysetTLSDomain},
		{"binding names no domain", func(t *testing.T) *attestation.RawAttestation { t.Helper(); return parse(t, nil) }, keysetTLSDomain, "downstream_tls_binding names"},
		{"binding names another domain", func(t *testing.T) *attestation.RawAttestation {
			t.Helper()
			raw := bound(parse(t, nil))
			raw.ACIDownstreamTLSDomain = "tee.redpill.ai"
			return raw
		}, keysetTLSDomain, `downstream_tls_binding names "tee.redpill.ai"`},
		{"binding names another key", func(t *testing.T) *attestation.RawAttestation {
			t.Helper()
			raw := bound(parse(t, nil))
			raw.ACIDownstreamTLSSPKI = strings.Repeat("00", 32)
			return raw
		}, keysetTLSDomain, "downstream_tls_binding names"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := aci.TLSKeyForDomain(tc.raw(t), tc.domain)
			if err == nil || !strings.Contains(err.Error(), tc.want) || got != "" {
				t.Fatalf("key = %q, err = %v; want error containing %q", got, err, tc.want)
			}
		})
	}
}

// TestStatementReportDataVerifierRefusesUnusableReport checks the refusals
// that come before the REPORTDATA comparison.
func TestStatementReportDataVerifierRefusesUnusableReport(t *testing.T) {
	nonce := attestation.NewNonce()
	var reportData [64]byte
	v := aci.StatementReportDataVerifier{}
	if detail, err := v.VerifyReportData(reportData, &attestation.RawAttestation{}, nonce); err == nil || !strings.Contains(err.Error(), "needs the report of") || detail != "" {
		t.Errorf("non-canonical report: detail = %q, err = %v", detail, err)
	}
	if detail, err := v.VerifyReportData(reportData, &attestation.RawAttestation{ACICanonicalReport: true}, nonce); err == nil || !strings.Contains(err.Error(), "workload keyset not available") || detail != "" {
		t.Errorf("missing keyset: detail = %q, err = %v", detail, err)
	}
	raw, err := aci.ParseCanonical(context.Background(), canonicalBody(t), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	if detail, err := v.VerifyReportData(reportData, raw, nonce); err == nil || !strings.Contains(err.Error(), "REPORTDATA is not sha256 of the ACI/1 statement") || detail != "" {
		t.Errorf("all-zero REPORTDATA: detail = %q, err = %v", detail, err)
	}
}

// TestE2EERefusesMalformedMembers checks the refusals of members that the
// encryptor must parse before it can tell what is free text.
func TestE2EERefusesMalformedMembers(t *testing.T) {
	gw := aciv2test.New(t)
	raw := &attestation.RawAttestation{BackendFormat: attestation.FormatACI1, SigningKey: gw.PubKeyHex()}
	const user = `{"role":"user","content":"hi"}`
	for _, tc := range []struct{ name, body, want string }{
		{"messages is a string", `{"model":"m","messages":"x"}`, "parse messages for E2EE v2"},
		{"messages member is a number", `{"model":"m","messages":[5]}`, "parse messages for E2EE v2"},
		{"response_format is a string", `{"model":"m","messages":[` + user + `],"response_format":"json"}`, "parse response_format for E2EE v2"},
		{"content is a boolean", `{"model":"m","messages":[{"role":"user","content":true}]}`, "message 0: unsupported content type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := aci.NewE2EE().EncryptRequest([]byte(tc.body), raw, e2ee.EndpointChat)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one containing %q", err, tc.want)
			}
			if result.Session != nil || result.Body != nil {
				t.Fatal("a refused request returned a session or a body")
			}
		})
	}
}

// TestResponseHashReceivedAndLimit checks that Received hashes the bytes read
// so far without reading more, and that FinishLimit refuses a tail past its
// limit but accepts one at the limit.
func TestResponseHashReceivedAndLimit(t *testing.T) {
	h := aci.NewResponseHash(strings.NewReader("0123456789"))
	if _, err := io.ReadFull(h, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if got, want := h.Received(), sha256.Sum256([]byte("0123")); got != want {
		t.Fatalf("Received = %x, want the hash of the first 4 bytes", got)
	}
	sum, err := h.FinishLimit(6)
	if err != nil || sum != sha256.Sum256([]byte("0123456789")) {
		t.Fatalf("FinishLimit at the limit = %x, %v", sum, err)
	}

	over := aci.NewResponseHash(strings.NewReader("0123456789"))
	if _, err := io.ReadFull(over, make([]byte, 4)); err != nil {
		t.Fatal(err)
	}
	if sum, err := over.FinishLimit(5); err == nil || !strings.Contains(err.Error(), "more than 5 bytes") || sum != [32]byte{} {
		t.Fatalf("FinishLimit past the limit = %x, %v", sum, err)
	}
}
