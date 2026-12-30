package aci

import (
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/attestation"
	"github.com/13rac1/teep/internal/capture"
	"github.com/13rac1/teep/internal/e2ee"
)

// The capture provides an independent nonce, quote and both KMS signatures.
// Its historical chat used v2. No exchange result enters this test.
func canonicalV21Fixture(t *testing.T, fixture string) (*attestation.RawAttestation, capture.Manifest) {
	t.Helper()
	m, entries, err := capture.Load("../../integration/testdata/current/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ParseCanonical(t.Context(), entries[0].Body, m.Provider)
	if err != nil {
		t.Fatal(err)
	}
	if raw.ACIV2Permitted || raw.ACIV21KeyID == "" || len(raw.ACIV21Key) != 64 || raw.E2EEKeyType() != "x25519-v2.1" {
		t.Fatal("v2.1 suite was not selected")
	}
	return raw, m
}

func TestCanonicalV21AuthenticatedSelection(t *testing.T) {
	for _, name := range []string{"phalacloud_aci", "phalacloud_aci_rapid"} {
		t.Run(name, func(t *testing.T) {
			raw, manifest := canonicalV21Fixture(t, name)
			nonce, err := attestation.ParseNonce(manifest.NonceHex)
			if err != nil {
				t.Fatal(err)
			}
			quote := attestation.VerifyTDXQuoteOffline(t.Context(), raw.GatewayIntelQuote, manifest.CapturedAt)
			quote.ReportDataBindingDetail, quote.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, raw, nonce)
			keyset := VerifyKeyset(raw, manifest.CapturedAt, GatewayPins())
			input := &attestation.ReportInput{
				Provider: manifest.Provider, Model: manifest.Model, Raw: raw, Nonce: nonce,
				GatewayNonce: nonce, GatewayTDX: quote, GatewayEventLog: raw.GatewayEventLog,
				ACIKeyset: keyset, E2EEKeyBoundByGateway: true, E2EEConfigured: true,
				AllowFail: attestation.PhalaCloudACIDefaultAllowFail,
			}
			report := attestation.BuildReport(input)
			if err := report.ValidateACISuite(); err != nil {
				t.Fatalf("v2.1 selection: %v, keyset verification: %v", err, keyset.Err)
			}
			if report.ACI == nil || subtle.ConstantTimeCompare([]byte(report.ACI.V21Key), []byte(raw.ACIV21Key)) != 1 || report.ACI.V21KeyID != raw.ACIV21KeyID || report.ACI.V2Permitted || !keyset.CustodyChainValid {
				t.Fatal("authorization lost the v2.1 identity or selected v2")
			}
			const factor = attestation.FactorACIX25519Derivation
			input.AllowFail = slices.DeleteFunc(slices.Clone(input.AllowFail), func(f string) bool { return f == factor })
			strict := attestation.BuildReport(input)
			if strict.ValidateACISuite() == nil || !slices.ContainsFunc(strict.BlockedFactors(), func(f attestation.FactorResult) bool { return f.Name == factor }) {
				t.Fatal("strict derivation policy did not refuse v2.1")
			}
			input.AllowFail = attestation.KnownFactors
			for _, tc := range []struct {
				name   string
				change func(*attestation.ReportInput)
			}{
				{"REPORTDATA", func(in *attestation.ReportInput) { in.GatewayTDX.ReportDataBindingErr = errors.New("wrong nonce") }},
				{"signature", func(in *attestation.ReportInput) { in.GatewayTDX.SignatureErr = errors.New("invalid") }},
				{"application", func(in *attestation.ReportInput) { in.GatewayEventLog = nil }},
				{"expired", func(in *attestation.ReportInput) {
					in.ACIKeyset = VerifyKeyset(in.Raw, time.Unix(in.Raw.ACIKeysetNotAfter, 0), GatewayPins())
				}},
				{"absent proof", func(in *attestation.ReportInput) { in.ACIKeyset = nil }},
				{"key ID", func(in *attestation.ReportInput) { in.Raw.ACIV21KeyID += "x" }},
				{"key bytes", func(in *attestation.ReportInput) { in.Raw.ACIV21Key = strings.Repeat("00", 32) }},
			} {
				t.Run(tc.name, func(t *testing.T) {
					changed, rawCopy, quoteCopy := *input, *raw, *quote
					changed.Raw = &rawCopy
					changed.GatewayTDX = &quoteCopy
					tc.change(&changed)
					failed := attestation.BuildReport(&changed)
					if (failed.ACI != nil && (failed.ACI.V21Key != "" || failed.ACI.V21KeyID != "")) || failed.ValidateACISuite() == nil || !failed.Blocked() {
						t.Fatal("unbound key available for encryption")
					}
				})
			}
		})
	}
}

func TestCanonicalKeysetBinding(t *testing.T) {
	raw, m := canonicalV21Fixture(t, "phalacloud_aci")
	nonce, err := attestation.ParseNonce(m.NonceHex)
	if err != nil {
		t.Fatal(err)
	}
	quote := attestation.VerifyTDXQuoteOffline(t.Context(), raw.GatewayIntelQuote, m.CapturedAt)
	quote.ReportDataBindingDetail, quote.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, raw, nonce)
	ks := VerifyKeyset(raw, m.CapturedAt, GatewayPins())
	for _, tc := range []struct {
		name   string
		change func(*attestation.ReportInput)
		want   attestation.Status
	}{
		{"valid", nil, attestation.Pass},
		{"missing quote", func(in *attestation.ReportInput) { in.GatewayTDX = nil }, attestation.Fail},
		{"missing bytes", func(in *attestation.ReportInput) { in.Raw.GatewayIntelQuote = "" }, attestation.Fail},
		{"malformed", func(in *attestation.ReportInput) { in.GatewayTDX.ParseErr = errors.New("invalid quote") }, attestation.Fail},
		{"certificate", func(in *attestation.ReportInput) { in.GatewayTDX.CertChainErr = errors.New("invalid certificate") }, attestation.Fail},
		{"signature", func(in *attestation.ReportInput) { in.GatewayTDX.SignatureErr = errors.New("invalid signature") }, attestation.Fail},
		{"missing verifier", func(in *attestation.ReportInput) { in.GatewayTDX.ReportDataBindingDetail = "" }, attestation.Fail},
		{"wrong challenge", func(in *attestation.ReportInput) {
			in.GatewayTDX.ReportDataBindingDetail, in.GatewayTDX.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, in.Raw, attestation.NewNonce())
		}, attestation.Fail},
		{"wrong digest", func(in *attestation.ReportInput) {
			in.Raw.ACIWorkloadKeysetDigest = "sha256:" + strings.Repeat("0", 64)
			in.GatewayTDX.ReportDataBindingDetail, in.GatewayTDX.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, in.Raw, nonce)
		}, attestation.Fail},
		{"expired", func(in *attestation.ReportInput) {
			in.ACIKeyset = VerifyKeyset(in.Raw, time.Unix(in.Raw.ACIKeysetNotAfter, 0), GatewayPins())
		}, attestation.Pass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, q := *raw, *quote
			input := &attestation.ReportInput{Provider: m.Provider, Model: m.Model, Raw: &r, Nonce: nonce, GatewayNonce: nonce, GatewayTDX: &q, GatewayEventLog: r.GatewayEventLog, ACIKeyset: ks, E2EEKeyBoundByGateway: true, E2EEConfigured: true, AllowFail: attestation.PhalaCloudACIDefaultAllowFail}
			if tc.change != nil {
				tc.change(input)
			}
			report := attestation.BuildReport(input)
			if !slices.ContainsFunc(report.Factors, func(f attestation.FactorResult) bool {
				return f.Name == attestation.FactorACIKeysetBinding && f.Status == tc.want && f.Enforced
			}) {
				t.Fatalf("missing enforced binding result %v", tc.want)
			}
			if tc.want == attestation.Fail && (!report.Blocked() || (report.ACI != nil && report.ACI.V21Key != "")) {
				t.Fatal("unverified keyset admitted")
			}
		})
	}
}

func TestCanonicalV21CustodyRefusal(t *testing.T) {
	raw, m := canonicalV21Fixture(t, "phalacloud_aci")
	source := raw.ACIKeyCustody.(*aciKeyCustody)
	for _, tc := range []struct {
		name   string
		change func(*aciKeyCustody, *aciCustodyKey)
	}{
		{"absent", func(c *aciKeyCustody, _ *aciCustodyKey) {
			c.Keys = slices.DeleteFunc(c.Keys, func(k aciCustodyKey) bool { return k.Role == "e2ee-x25519" })
		}},
		{"duplicate", func(c *aciKeyCustody, k *aciCustodyKey) { c.Keys = append(c.Keys, *k) }},
		{"ambiguous role", func(c *aciKeyCustody, k *aciCustodyKey) {
			other := *k
			other.Purpose = "other"
			c.Keys = append(c.Keys, other)
		}},
		{"purpose", func(_ *aciKeyCustody, k *aciCustodyKey) { k.Purpose = "other" }},
		{"algorithm", func(_ *aciKeyCustody, k *aciCustodyKey) { k.Algo = e2ee.ACIv21Algo }},
		{"path", func(_ *aciKeyCustody, k *aciCustodyKey) { k.Path = "other" }},
		{"role", func(_ *aciKeyCustody, k *aciCustodyKey) { k.Role = "other" }},
		{"key", func(_ *aciKeyCustody, k *aciCustodyKey) { k.PublicKey = strings.Repeat("01", 32) }},
		{"counterpart", func(_ *aciKeyCustody, k *aciCustodyKey) { k.KMSPublicKey = source.Keys[1].KMSPublicKey }},
		{"purpose signature", func(_ *aciKeyCustody, k *aciCustodyKey) { k.SignatureChain[0] = source.Keys[1].SignatureChain[0] }},
		{"root signature", func(_ *aciKeyCustody, k *aciCustodyKey) { k.SignatureChain[1] = k.SignatureChain[0] }},
		{"short chain", func(_ *aciKeyCustody, k *aciCustodyKey) { k.SignatureChain = k.SignatureChain[:1] }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			altered, custody := *raw, *source
			custody.Keys = slices.Clone(source.Keys)
			entry, err := custodyEntryForPurpose(&custody, "aci.e2ee.x25519.v1")
			if err != nil {
				t.Fatal(err)
			}
			entry.SignatureChain = slices.Clone(entry.SignatureChain)
			tc.change(&custody, entry)
			altered.ACIKeyCustody = &custody
			result := VerifyKeyset(&altered, m.CapturedAt, GatewayPins())
			if result.Err == nil || !result.KeysetDigestMatch || !result.SigningKeyInKeyset || result.CustodyChainValid || result.ACIV21Key != "" || result.ACIV21KeyID != "" {
				t.Fatal("invalid X25519 custody did not independently prevent selection")
			}
		})
	}
}

func TestCanonicalV21KeyRefusal(t *testing.T) {
	raw, _ := canonicalV21Fixture(t, "phalacloud_aci")
	key := aciKey{KeyID: raw.ACIV21KeyID, PublicKey: raw.ACIV21Key, Algo: e2ee.ACIv21Algo}
	other := key
	other.Algo = x25519Algo
	other.PublicKey = strings.Repeat("01", 32)
	for name, keys := range map[string][]aciKey{
		"duplicate":          {key, key},
		"shared ID conflict": {key, other},
		"unknown suite":      {key, {KeyID: "other", Algo: "unknown"}},
		"missing ID":         {{Algo: key.Algo, PublicKey: key.PublicKey}},
		"low order":          {{Algo: key.Algo, KeyID: key.KeyID, PublicKey: strings.Repeat("00", 32)}},
		"malformed":          {{Algo: key.Algo, KeyID: key.KeyID, PublicKey: "bad"}},
	} {
		t.Run(name, func(t *testing.T) {
			if selected, v2, err := canonicalSuite(&aciWorkloadKeyset{E2EEPublicKeys: keys}); err == nil || selected != nil || v2 {
				t.Fatal("invalid suite accepted")
			}
		})
	}
}

// The custody object lies outside the statement. Its encoding can change
// independently, but its public key must match the signed v2.1 key.
func TestCanonicalV21CustodyEncoding(t *testing.T) {
	raw, m := canonicalV21Fixture(t, "phalacloud_aci")
	custody := raw.ACIKeyCustody.(*aciKeyCustody)
	entry, err := custodyEntryForPurpose(custody, "aci.e2ee.x25519.v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"prefix", "0x" + raw.ACIV21Key, true},
		{"uppercase", strings.ToUpper(raw.ACIV21Key), true},
		{"other key", "0x" + strings.Repeat("AB", 32), false},
		{"two prefixes", "0x0x" + raw.ACIV21Key, false},
		{"invalid hex", "0x" + strings.Repeat("zz", 32), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry.PublicKey = tc.value
			result := VerifyKeyset(raw, m.CapturedAt, GatewayPins())
			if result.CustodyChainValid != tc.valid || !result.KeysetDigestMatch {
				t.Fatal("incorrect custody or digest decision")
			}
		})
	}
}

func TestCanonicalCustodyPolicyConsistency(t *testing.T) {
	t.Run("canonical_v2", func(t *testing.T) {
		body, err := os.ReadFile("testdata/canonical_report.json")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ParseCanonical(t.Context(), body, "phalacloud")
		if err != nil {
			t.Fatal(err)
		}
		if !raw.ACIV2Permitted {
			t.Fatal("expected v2-only canonical fixture")
		}
		at, err := time.Parse(time.RFC3339, "2026-11-13T07:32:54Z")
		if err != nil {
			t.Fatal(err)
		}
		nonce, err := attestation.ParseNonce("557795a30c4cb185cdea0585d1a45fdfe4a56c95c239d572a91988a97b26a3eb")
		if err != nil {
			t.Fatal(err)
		}
		quote := attestation.VerifyTDXQuoteOffline(t.Context(), raw.GatewayIntelQuote, at)
		quote.ReportDataBindingDetail, quote.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, raw, nonce)

		buildV2 := func(verifyAt time.Time, pins Pins, allowFail []string, dropEventLog bool) *attestation.VerificationReport {
			var evLog []attestation.EventLogEntry
			if !dropEventLog {
				evLog = raw.GatewayEventLog
			}
			return attestation.BuildReport(&attestation.ReportInput{
				Provider: "phalacloud", Model: "qwen/qwen3.8-27b", Raw: raw, Nonce: nonce,
				GatewayNonce: nonce, GatewayTDX: quote, GatewayEventLog: evLog,
				ACIKeyset: VerifyKeyset(raw, verifyAt, pins), E2EEKeyBoundByGateway: true, E2EEConfigured: true,
				AllowFail: allowFail,
			})
		}

		allowCustody := append(slices.Clone(attestation.PhalaCloudACIDefaultAllowFail), attestation.FactorACIKeyCustody)

		// >365-day not_after must stay rejected even when aci_key_custody is in allow_fail.
		tooDistantNow := time.Unix(raw.ACIKeysetNotAfter, 0).Add(-400 * 24 * time.Hour)
		if r := buildV2(tooDistantNow, GatewayPins(), allowCustody, false); r.ValidateACISuite() == nil {
			t.Fatal("canonical v2 allowed >365-day keyset under aci_key_custody allow_fail")
		}

		// Past-expired keyset stays rejected by both ValidateACISuite and ACIKeysetExpired.
		expiredNow := time.Unix(raw.ACIKeysetNotAfter, 0)
		if r := buildV2(expiredNow, GatewayPins(), allowCustody, false); r.ValidateACISuite() == nil || !r.ACIKeysetExpired(expiredNow) {
			t.Fatal("canonical v2 allowed expired keyset under aci_key_custody allow_fail")
		}

		custodyBlocked := func(r *attestation.VerificationReport) bool {
			return slices.ContainsFunc(r.BlockedFactors(), func(f attestation.FactorResult) bool {
				return f.Name == attestation.FactorACIKeyCustody
			})
		}

		// Unlisted KMS identity is blocked under default policy.
		if r := buildV2(at, Pins{}, attestation.PhalaCloudACIDefaultAllowFail, false); !custodyBlocked(r) || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2 allowed unlisted KMS identity under default policy")
		}

		// Unlisted KMS identity on an authenticated gateway is permitted with explicit allow_fail.
		if r := buildV2(at, Pins{}, allowCustody, false); custodyBlocked(r) || r.ValidateACISuite() != nil {
			t.Fatalf("canonical v2 refused unlisted KMS identity with explicit allow_fail: custodyBlocked=%v err=%v", custodyBlocked(r), r.ValidateACISuite())
		}

		// Unlisted KMS identity with an unauthenticated gateway event log stays refused.
		if r := buildV2(at, Pins{}, allowCustody, true); r.ValidateACISuite() == nil {
			t.Fatal("canonical v2 allowed custody waiver without authenticated gateway event log")
		}
	})

	t.Run("canonical_v21", func(t *testing.T) {
		raw, manifest := canonicalV21Fixture(t, "phalacloud_aci")
		nonce, err := attestation.ParseNonce(manifest.NonceHex)
		if err != nil {
			t.Fatal(err)
		}
		quote := attestation.VerifyTDXQuoteOffline(t.Context(), raw.GatewayIntelQuote, manifest.CapturedAt)
		quote.ReportDataBindingDetail, quote.ReportDataBindingErr = StatementReportDataVerifier{}.VerifyReportData(quote.ReportData, raw, nonce)

		allowCustody := append(slices.Clone(attestation.PhalaCloudACIDefaultAllowFail), attestation.FactorACIKeyCustody)

		buildV21 := func(r *attestation.RawAttestation, verifyAt time.Time, pins Pins, allowFail []string) *attestation.VerificationReport {
			return attestation.BuildReport(&attestation.ReportInput{
				Provider: manifest.Provider, Model: manifest.Model, Raw: r, Nonce: nonce,
				GatewayNonce: nonce, GatewayTDX: quote, GatewayEventLog: r.GatewayEventLog,
				ACIKeyset: VerifyKeyset(r, verifyAt, pins), E2EEKeyBoundByGateway: true, E2EEConfigured: true,
				AllowFail: allowFail,
			})
		}

		custodyBlocked := func(r *attestation.VerificationReport) bool {
			return slices.ContainsFunc(r.BlockedFactors(), func(f attestation.FactorResult) bool {
				return f.Name == attestation.FactorACIKeyCustody
			})
		}

		// Unlisted KMS identity is blocked under default policy.
		if r := buildV21(raw, manifest.CapturedAt, Pins{}, attestation.PhalaCloudACIDefaultAllowFail); !custodyBlocked(r) || r.ACI.V21Key != "" || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2.1 allowed unlisted KMS identity under default policy")
		}

		// Unlisted KMS identity where both secp256k1 and X25519 chains recover the same root is permitted with allow_fail.
		if r := buildV21(raw, manifest.CapturedAt, Pins{}, allowCustody); custodyBlocked(r) || r.ACI.V21Key != raw.ACIV21Key || r.ValidateACISuite() != nil {
			t.Fatalf("canonical v2.1 refused consistent unlisted KMS identity with allow_fail: custodyBlocked=%v key=%q err=%v", custodyBlocked(r), r.ACI.V21Key, r.ValidateACISuite())
		}

		// >365-day not_after stays blocked even with allow_fail.
		tooDistantNow := time.Unix(raw.ACIKeysetNotAfter, 0).Add(-400 * 24 * time.Hour)
		if r := buildV21(raw, tooDistantNow, GatewayPins(), allowCustody); r.ACI.V21Key != "" || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2.1 allowed >365-day keyset under aci_key_custody allow_fail")
		}

		// Altered X25519 signature (different recovered root) must NOT qualify as unlistedIdentityOnly.
		source := raw.ACIKeyCustody.(*aciKeyCustody)
		tamperRoot := func(purpose string) *attestation.RawAttestation {
			altered, custody := *raw, *source
			custody.Keys = slices.Clone(source.Keys)
			entry, err := custodyEntryForPurpose(&custody, purpose)
			if err != nil {
				t.Fatal(err)
			}
			entry.SignatureChain = slices.Clone(entry.SignatureChain)
			sig, err := hex.DecodeString(entry.SignatureChain[1])
			if err != nil {
				t.Fatal(err)
			}
			sig[0] ^= 0x01
			entry.SignatureChain[1] = hex.EncodeToString(sig)
			altered.ACIKeyCustody = &custody
			return &altered
		}
		if r := buildV21(tamperRoot("aci.e2ee.x25519.v1"), manifest.CapturedAt, Pins{}, allowCustody); r.ACI.V21Key != "" || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2.1 allowed mismatched unlisted KMS root on X25519 chain")
		}

		// Altered secp256k1 signature (unlisted root) with valid listed X25519 chain must NOT qualify.
		if r := buildV21(tamperRoot(e2eeCustodyPurpose), manifest.CapturedAt, GatewayPins(), allowCustody); r.ACI.V21Key != "" || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2.1 allowed split roots (unlisted secp256k1 + listed X25519)")
		}

		// Unlisted KMS identity without an authenticated gateway event log stays refused.
		noEventLog := *raw
		noEventLog.GatewayEventLog = nil
		if r := buildV21(&noEventLog, manifest.CapturedAt, Pins{}, allowCustody); r.ACI.V21Key != "" || r.ValidateACISuite() == nil {
			t.Fatal("canonical v2.1 allowed custody waiver without authenticated gateway event log")
		}
	})
}
