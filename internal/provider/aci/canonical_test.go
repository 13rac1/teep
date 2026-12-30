package aci_test

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/e2ee"
	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/aci"
	"github.com/13rac1/teep/internal/provider/phalacloud"
)

// The canonical report test vector is the body of a live request to
// /v1/aci/attestation on tee.redpill.ai, with its client nonce and time.
const (
	canonicalNonce = "557795a30c4cb185cdea0585d1a45fdfe4a56c95c239d572a91988a97b26a3eb"
	canonicalTime  = "2026-11-13T07:32:54Z"
)

func canonicalBody(t *testing.T) []byte {
	t.Helper()
	body, err := os.ReadFile("testdata/canonical_report.json")
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// mutateCanonical decodes the report, applies change and encodes it again.
func mutateCanonical(t *testing.T, change func(top map[string]any)) []byte {
	t.Helper()
	var top map[string]any
	if err := json.Unmarshal(canonicalBody(t), &top); err != nil {
		t.Fatal(err)
	}
	change(top)
	out, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestParseCanonical(t *testing.T) {
	raw, err := aci.ParseCanonical(context.Background(), canonicalBody(t), "phalacloud")
	if err != nil {
		t.Fatalf("ParseCanonical: %v", err)
	}
	if !raw.ACICanonicalReport || raw.ACIGatewayVariant || raw.BackendFormat != attestation.FormatACI1 {
		t.Errorf("canonical=%v gateway=%v format=%q", raw.ACICanonicalReport, raw.ACIGatewayVariant, raw.BackendFormat)
	}
	if len(raw.SigningKey) != 130 || !strings.HasPrefix(raw.SigningKey, "04") || raw.GatewayIntelQuote == "" || raw.Nonce != "" {
		t.Errorf("signing key %q, quote %d, nonce %q", raw.SigningKey, len(raw.GatewayIntelQuote), raw.Nonce)
	}
	if len(raw.UnknownFields) != 0 || len(raw.MissingFields) != 0 {
		t.Errorf("unknown %v missing %v", raw.UnknownFields, raw.MissingFields)
	}
}

func attestationMap(top map[string]any) map[string]any { return top["attestation"].(map[string]any) }

func keysetMap(top map[string]any) map[string]any {
	return attestationMap(top)["workload_keyset"].(map[string]any)
}

// Every absent member and every keyset without exactly one secp256k1 E2EE
// v2 key fails the parse.
func TestParseCanonicalRefusesMalformedReports(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(top map[string]any)
		want   string
	}{
		{"absent report_data", func(top map[string]any) { delete(attestationMap(top), "report_data") }, "lacks fields"},
		{"absent service_capabilities", func(top map[string]any) { delete(top, "service_capabilities") }, "lacks fields"},
		{"absent member of a keyset entry", func(top map[string]any) {
			delete(keysetMap(top)["e2ee_public_keys"].([]any)[0].(map[string]any), "algo")
		}, "lacks fields"},
		{"absent evidence member", func(top map[string]any) {
			delete(attestationMap(top)["evidence"].(map[string]any), "downstream_tls_binding")
		}, "lacks fields"},
		{"other api_version", func(top map[string]any) { top["api_version"] = "aci/2" }, "api_version"},
		{"no secp256k1 key", func(top map[string]any) {
			keys := keysetMap(top)["e2ee_public_keys"].([]any)
			keysetMap(top)["e2ee_public_keys"] = []any{keys[1]}
		}, "no uncompressed"},
		{"two secp256k1 keys", func(top map[string]any) {
			keys := keysetMap(top)["e2ee_public_keys"].([]any)
			keysetMap(top)["e2ee_public_keys"] = append(keys, keys[0])
		}, "more than one"},
		{"empty first secp256k1 key", func(top map[string]any) {
			keys := keysetMap(top)["e2ee_public_keys"].([]any)
			first := maps.Clone(keys[0].(map[string]any))
			first["public_key"] = ""
			keysetMap(top)["e2ee_public_keys"] = append([]any{first}, keys...)
		}, "more than one"},
		{"empty quote", func(top map[string]any) {
			attestationMap(top)["evidence"].(map[string]any)["quote"] = ""
		}, "quote is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := aci.ParseCanonical(context.Background(), mutateCanonical(t, tc.change), "phalacloud")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
	dup := append([]byte(`{"api_version":"aci/1",`), canonicalBody(t)[1:]...)
	if _, err := aci.ParseCanonical(context.Background(), dup, "phalacloud"); err == nil {
		t.Error("duplicate member accepted")
	}
}

// The statement verifier accepts the live quote with its client nonce, and
// fails another nonce, a keyset that does not hash to the declared digest,
// and a report that is not canonical.
func TestStatementReportDataVerifier(t *testing.T) {
	ctx := context.Background()
	at, err := time.Parse(time.RFC3339, canonicalTime)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(canonicalNonce)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := aci.ParseCanonical(ctx, canonicalBody(t), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	quote := attestation.VerifyTDXQuoteOffline(ctx, raw.GatewayIntelQuote, at)
	if quote.ParseErr != nil || quote.SignatureErr != nil || quote.CertChainErr != nil {
		t.Fatalf("quote: parse=%v signature=%v chain=%v", quote.ParseErr, quote.SignatureErr, quote.CertChainErr)
	}
	v := aci.StatementReportDataVerifier{}
	detail, err := v.VerifyReportData(quote.ReportData, raw, nonce)
	if err != nil || !strings.Contains(detail, "binds the keyset digest") {
		t.Fatalf("VerifyReportData = %q, %v", detail, err)
	}
	if _, err := v.VerifyReportData(quote.ReportData, raw, attestation.NewNonce()); err == nil {
		t.Error("another nonce passed")
	}
	tampered, err := aci.ParseCanonical(ctx, mutateCanonical(t, func(top map[string]any) {
		keysetMap(top)["subject"] = "app-id:0x00"
	}), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyReportData(quote.ReportData, tampered, nonce); err == nil || !strings.Contains(err.Error(), "is not the digest of the keyset") {
		t.Errorf("changed keyset: err = %v", err)
	}
	zeroEchoes, err := aci.ParseCanonical(ctx, mutateCanonical(t, func(top map[string]any) {
		att := top["attestation"].(map[string]any)
		att["report_data"] = strings.Repeat("00", 32)
		att["evidence"].(map[string]any)["quote_report_data"] = strings.Repeat("00", 64)
	}), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyReportData(quote.ReportData, zeroEchoes, nonce); err == nil || !strings.Contains(err.Error(), "quote_report_data") {
		t.Errorf("zeroed echoes contradicting signed quote: err = %v, want quote_report_data mismatch", err)
	}
	gateway, err := aci.Parse(ctx, func() []byte {
		b, err := os.ReadFile("testdata/gateway_variant.json")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}(), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyReportData(quote.ReportData, gateway, nonce); err == nil {
		t.Error("a report of the compatibility route passed the statement verifier")
	}
}

// A full report of the canonical body with the Phala Cloud allow_fail list:
// the statement binding and the key custody pass and are enforced; the nonce
// factors and the GPU factors do not pass and are allowed. The measurement,
// compose and event log factors need the policy inputs of verify.Run and are
// covered by the replay tests.
func TestBuildReportCanonicalBody(t *testing.T) {
	ctx := context.Background()
	at, err := time.Parse(time.RFC3339, canonicalTime)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := attestation.ParseNonce(canonicalNonce)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := aci.ParseCanonical(ctx, canonicalBody(t), "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	gatewayTDX := attestation.VerifyTDXQuoteOffline(ctx, raw.GatewayIntelQuote, at)
	gatewayTDX.ReportDataBindingDetail, gatewayTDX.ReportDataBindingErr = aci.StatementReportDataVerifier{}.VerifyReportData(gatewayTDX.ReportData, raw, nonce)
	report := attestation.BuildReport(&attestation.ReportInput{
		Provider:              "phalacloud",
		Model:                 "qwen/qwen3.8-27b",
		Raw:                   raw,
		Nonce:                 nonce,
		AllowFail:             attestation.PhalaCloudACIDefaultAllowFail,
		GatewayTDX:            gatewayTDX,
		GatewayNonceHex:       raw.GatewayNonceHex,
		GatewayNonce:          nonce,
		Nvidia:                attestation.VerifyNVIDIAPayload(ctx, raw.NvidiaPayload, nonce),
		ACIKeyset:             aci.VerifyKeyset(raw, at, aci.GatewayPins()),
		E2EEKeyBoundByGateway: true,
	})
	if report.ACI == nil || !report.ACI.V2Permitted || !raw.ACIV2Permitted {
		t.Error("the authenticated v2-only keyset must remain eligible")
	}
	if report.ACI == nil || report.ACI.KeysetDigest != raw.ACIWorkloadKeysetDigest {
		t.Errorf("report keyset digest %q, want %q", report.ACI.KeysetDigest, raw.ACIWorkloadKeysetDigest)
	}
	for _, tc := range []struct {
		name     string
		status   attestation.Status
		enforced bool
		detail   string
	}{
		{attestation.FactorNonceMatch, attestation.Fail, false, "no echoed nonce; freshness rests on gateway_tee_reportdata_binding"},
		{attestation.FactorGWNonceMatch, attestation.Fail, false, "no echoed nonce"},
		{attestation.FactorGWReportData, attestation.Pass, true, "binds the keyset digest"},
		{attestation.FactorACIKeysetBinding, attestation.Pass, true, "binds the workload keyset digest and client nonce"},
		{attestation.FactorACIKeyCustody, attestation.Pass, true, "e2ee key custody chain verified"},
		{attestation.FactorNvidiaSignature, attestation.Fail, false, ""},
	} {
		var found bool
		for _, f := range report.Factors {
			if f.Name != tc.name {
				continue
			}
			found = true
			if f.Status != tc.status || f.Enforced != tc.enforced || !strings.Contains(f.Detail, tc.detail) {
				t.Errorf("%s = %v enforced=%v %q, want %v enforced=%v with %q", tc.name, f.Status, f.Enforced, f.Detail, tc.status, tc.enforced, tc.detail)
			}
		}
		if !found {
			t.Errorf("factor %s missing from the report", tc.name)
		}
	}
	if !t.Failed() {
		checkCanonicalEncryption(t, raw, report)
	}
	// The report carries no GPU evidence: the GPU nonce factor does not pass
	// and is not enforced.
	for _, f := range report.Factors {
		if f.Name == attestation.FactorNvidiaClientNonce && (f.Status == attestation.Pass || f.Enforced) {
			t.Errorf("%s = %v enforced=%v", f.Name, f.Status, f.Enforced)
		}
	}
}

func checkCanonicalEncryption(t *testing.T, raw *attestation.RawAttestation, report *attestation.VerificationReport) {
	t.Helper()
	body := []byte(`{"model":"qwen/qwen3.8-27b","messages":[{"role":"user","content":"test"}]}`)
	if err := report.ValidateACISuite(); err != nil {
		t.Fatal(err)
	}
	route, err := provider.NewResolvedRoute("https://tee.redpill.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{E2EE: true, ACISessions: true, Encryptor: aci.NewE2EE(), Preparer: phalacloud.NewPreparer("test")}
	req, encrypted, err := provider.PrepareInference(t.Context(), prov, route, &provider.InferenceInput{
		Body: body, SigningKey: raw.SigningKey, BackendFormat: report.BackendFormat,
		ACIV2Permitted: report.ACI.V2Permitted, ACIV21Key: report.ACI.V21Key, ACIV21KeyID: report.ACI.V21KeyID,
		Path: "/v1/chat/completions", ContentType: "application/json", Endpoint: e2ee.EndpointChat,
		ACISessionIDs: []string{strings.Repeat("1", 64)},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer req.Body.Close()
	defer encrypted.Session.Zero()
	if req.Header.Get("X-E2ee-Version") != "2" || subtle.ConstantTimeCompare([]byte(req.Header.Get("X-Model-Pub-Key")), []byte(raw.SigningKey)) != 1 {
		t.Error("v2 headers do not select the authenticated key")
	}
	if len(req.Header.Values("X-E2ee-Request-Key")) != 0 || provider.ReceiptRequestHash(&encrypted) == nil || encrypted.ACIForwardedHash == nil {
		t.Error("v2 request carried a v2.1 header or lacked receipt hashes")
	}
}

// A missing X-ACI-Keyset-Digest is an error; a different one is reported,
// not an error, because a response in flight continues (ACI/1 §5.2).
func TestCheckServedKeysetDigest(t *testing.T) {
	report := &attestation.VerificationReport{ACI: &attestation.ACIReportState{KeysetDigest: "sha256:aa"}}
	for _, tc := range []struct {
		served  string
		differs bool
		err     bool
	}{
		{"sha256:aa", false, false},
		{"sha256:bb", true, false},
		{"", false, true},
	} {
		h := map[string][]string{}
		if tc.served != "" {
			h["X-Aci-Keyset-Digest"] = []string{tc.served}
		}
		differs, err := attestation.CheckServedKeysetDigest(h, report)
		if differs != tc.differs || (err != nil) != tc.err {
			t.Errorf("served %q: differs=%v err=%v", tc.served, differs, err)
		}
	}
	if differs, err := attestation.CheckServedKeysetDigest(nil, &attestation.VerificationReport{}); differs || err != nil {
		t.Errorf("report without a canonical digest: differs=%v err=%v", differs, err)
	}
}

func TestCanonicalSuiteSelection(t *testing.T) {
	for _, tc := range []struct {
		name, algo string
		allowed    bool
	}{
		{"unsigned v2.1 advertisement", "", true},
		{"shared key ID and v2 only advertisement", "x25519-aes-256-gcm-hkdf-sha256-v2.1", false},
		{"unknown suite", "unknown", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := mutateCanonical(t, func(top map[string]any) {
				caps := top["service_capabilities"].(map[string]any)
				if tc.algo == "" {
					caps["supported_e2ee_versions"] = []string{"2.1"}
					return
				}
				caps["supported_e2ee_versions"] = []string{"2"}
				ks := keysetMap(top)
				keys := ks["e2ee_public_keys"].([]any)
				extra := maps.Clone(keys[1].(map[string]any))
				extra["algo"] = tc.algo
				ks["e2ee_public_keys"] = append([]any{extra}, keys...)
			})
			raw, err := aci.ParseCanonical(t.Context(), body, "phalacloud")
			if err != nil {
				t.Fatal(err)
			}
			if raw.ACIV2Permitted != tc.allowed {
				t.Error("suite selection ignored the canonical keys")
			}
		})
	}
}

// Select the normalized public key for encryption, while the keyset
// digest still covers the exact field value supplied in the report.
func TestCanonicalV21KeyEncoding(t *testing.T) {
	var original string
	body := mutateCanonical(t, func(top map[string]any) {
		ks := keysetMap(top)
		keys := ks["e2ee_public_keys"].([]any)
		v21 := maps.Clone(keys[1].(map[string]any))
		original = v21["public_key"].(string)
		v21["algo"] = e2ee.ACIv21Algo
		v21["public_key"] = "0x" + strings.ToUpper(original)
		ks["e2ee_public_keys"] = append(keys, v21)
	})
	raw, err := aci.ParseCanonical(t.Context(), body, "phalacloud")
	if err != nil {
		t.Fatal(err)
	}
	if raw.ACIV2Permitted || subtle.ConstantTimeCompare([]byte(raw.ACIV21Key), []byte(original)) != 1 {
		t.Fatal("incorrect suite or X25519 key normalization")
	}
	at, err := time.Parse(time.RFC3339, canonicalTime)
	if err != nil {
		t.Fatal(err)
	}
	result := aci.VerifyKeyset(raw, at, aci.GatewayPins())
	if result.Err != nil || result.KeysetDigestMatch || !result.CustodyChainValid {
		t.Fatal("key encoding changed the custody decision or hid the changed keyset")
	}
}

func TestCanonicalOHTTPGuards(t *testing.T) {
	body, err := os.ReadFile("testdata/canonical_ohttp.json")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := aci.ParseCanonical(t.Context(), body, "phalacloud")
	if err != nil {
		t.Fatalf("ParseCanonical(canonical_ohttp): %v", err)
	}
	if raw.ACIV2Permitted || raw.ACIV21KeyID == "" {
		t.Fatalf("expected v2.1 key selection alongside OHTTP, got v2=%v keyID=%q", raw.ACIV2Permitted, raw.ACIV21KeyID)
	}
	at, err := time.Parse(time.RFC3339Nano, "2026-12-25T22:38:53.563843Z")
	if err != nil {
		t.Fatal(err)
	}
	result := aci.VerifyKeyset(raw, at, aci.GatewayPins())
	if result.Err != nil || !result.CustodyChainValid || !result.KeysetDigestMatch || !result.KeysetNotExpired {
		t.Fatalf("VerifyKeyset(canonical_ohttp): %+v", result)
	}

	mutateOHTTP := func(change func(keys []any) []any) []byte {
		var top map[string]any
		if err := json.Unmarshal(body, &top); err != nil {
			t.Fatal(err)
		}
		ks := keysetMap(top)
		ks["e2ee_public_keys"] = change(ks["e2ee_public_keys"].([]any))
		out, err := json.Marshal(top)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	// OHTTP without a separate v2.1 chat key must fail closed.
	withoutV21 := mutateOHTTP(func(keys []any) []any {
		return []any{keys[0], keys[3]}
	})
	if _, err := aci.ParseCanonical(t.Context(), withoutV21, "phalacloud"); err == nil || !strings.Contains(err.Error(), "separate v2.1") {
		t.Errorf("OHTTP without v2.1 err = %v, want separate v2.1 refusal", err)
	}

	// OHTTP key colliding with the selected v2.1 key_id must fail closed.
	collidingID := mutateOHTTP(func(keys []any) []any {
		v21 := keys[2].(map[string]any)
		ohttp := maps.Clone(keys[3].(map[string]any))
		ohttp["key_id"] = v21["key_id"]
		return []any{keys[0], keys[1], keys[2], ohttp}
	})
	if _, err := aci.ParseCanonical(t.Context(), collidingID, "phalacloud"); err == nil || !strings.Contains(err.Error(), "conflicting v2.1 key ID") {
		t.Errorf("OHTTP colliding key_id err = %v, want conflicting v2.1 key ID", err)
	}
}
